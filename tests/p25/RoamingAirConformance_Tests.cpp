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
 * P25 air interface messages sent to and about roaming SUs, checked against exact octets derived by hand from the
 * message layouts: the receive channel of the explicit unit-to-unit voice channel grant, the Source ID Extension
 * that names a talker of another Home system in network and repeated RF voice, and the answer of a roaming SU to a
 * group affiliation query.
 *
 * The parity octets of every expected LDU1 link control (RS(24,12,13)) and the CRCs of every expected trunking
 * block and multiple block packet were computed outside this code base: RS(24,12,13) by polynomial division over
 * GF(2^6) with primitive polynomial x^6 + x + 1 and generator roots alpha^1 to alpha^12 (that computation reproduces
 * the parity of the 1011 Hz test pattern LDU1 below), the header and trunking block CRC as CRC-CCITT
 * (x^16 + x^12 + x^5 + 1, initial value 0, ones' complement), and the packet CRC as CRC-32 ($04C11DB7, initial value
 * 0, ones' complement), all most significant bit first.
 */

#include "host/Defines.h"
#include "common/edac/CRC.h"
#include "common/edac/Trellis.h"
#include "common/lookups/ChannelLookup.h"
#include "common/lookups/IdenTableLookup.h"
#include "common/lookups/RSSIInterpolator.h"
#include "common/lookups/RadioIdLookup.h"
#include "common/lookups/RadioAliasLookup.h"
#include "common/lookups/TalkgroupRulesLookup.h"
#include "common/network/NetRPC.h"
#include "common/network/Network.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingSuppData.h"
#include "common/p25/NID.h"
#include "common/p25/P25Defines.h"
#include "common/p25/P25Utils.h"
#include "common/p25/data/ConventionalRegistration.h"
#include "common/p25/data/DataHeader.h"
#include "common/p25/data/LowSpeedData.h"
#include "common/p25/lc/LC.h"
#include "common/p25/lc/TSBK.h"
#include "common/p25/lc/tsbk/TSBKFactory.h"
#include "common/Utils.h"
#include "host/p25/lookups/P25WuidLookup.h"
#include "host/modem/Modem.h"
#include "modem/port/IModemPort.h"
#include "host/HostTestHooks.h"

#include <catch2/catch_test_macros.hpp>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstring>
#include <vector>

extern network::NetRPC* g_RPC;
#include "host/p25/Control.h"
#include "host/p25/SuppDataControl.h"
#include "host/p25/UnitCallControl.h"

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /** @brief First WUID of the roaming pool ($E00000). */
    const uint32_t POOL_START = 0xE00000U;
    /** @brief Last WUID of the roaming pool. */
    const uint32_t POOL_END = 0xE000FFU;
    /** @brief Talkgroup of the group calls ($0FA1). */
    const uint32_t TALKGROUP = 4001U;
    /** @brief Announcement group this site announces by default ($FFFE). */
    const uint32_t SITE_ANNC_GROUP = 0xFFFEU;

    /** @brief LDU1 of the 1011 Hz test pattern from the firmware calibration constants (without the leading tag). */
    const uint8_t CAL_LDU1[p25::defines::P25_LDU_FRAME_LENGTH_BYTES] = {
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
    const uint8_t CAL_LDU2[p25::defines::P25_LDU_FRAME_LENGTH_BYTES] = {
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
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Saves the static link control and TSBK site data and restores both on destruction.
     * @ingroup host_p25
     */
    class AirSiteDataGuard {
    public:
        /**
         * @brief Initializes a new instance of the AirSiteDataGuard class, saving the current site data.
         */
        AirSiteDataGuard() : m_lc(p25::lc::LC::getSiteData()), m_tsbk(p25::lc::TSBK::getSiteData()) { /* stub */ }
        /**
         * @brief Finalizes a instance of the AirSiteDataGuard class, restoring the saved site data.
         */
        ~AirSiteDataGuard()
        {
            p25::lc::LC::setSiteData(m_lc);
            p25::lc::TSBK::setSiteData(m_tsbk);
        }

        /**
         * @brief Copying is not allowed; the guard restores the site data exactly once.
         */
        AirSiteDataGuard(const AirSiteDataGuard&) = delete;
        /**
         * @brief Copy assignment is not allowed; the guard restores the site data exactly once.
         * @returns AirSiteDataGuard& Not applicable; the operator is deleted.
         */
        AirSiteDataGuard& operator=(const AirSiteDataGuard&) = delete;

    private:
        const p25::SiteData m_lc;               //!< Link control site data in effect at construction.
        const p25::SiteData m_tsbk;             //!< TSBK site data in effect at construction.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Modem port that accepts every write and never returns data.
     * @ingroup host_p25
     */
    class AirModemPort final : public modem::port::IModemPort {
    public:
        /**
         * @brief Opens the port.
         * @returns bool Always true.
         */
        bool open() override { return true; }
        /**
         * @brief Reads from the port.
         * @param[out] buffer Unused.
         * @param length Unused.
         * @returns int Always zero.
         */
        int read(uint8_t* buffer, uint32_t length) override { (void)buffer; (void)length; return 0; }
        /**
         * @brief Writes to the port.
         * @param[in] buffer Unused.
         * @param length Number of bytes offered.
         * @returns int The offered length.
         */
        int write(const uint8_t* buffer, uint32_t length) override { (void)buffer; return (int)length; }
        /**
         * @brief Closes the port.
         */
        void close() override { }
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Host network marked running and answered as capable of home identities, writing to a bound loopback
     *  socket that nobody reads; network voice is queued into its receive buffer.
     * @ingroup host_p25
     */
    class AirNetwork final : public network::Network {
    public:
        /**
         * @brief Represents an LDU1 the host wrote to the network.
         * @ingroup host_p25
         */
        struct LDU1Write {
            p25::lc::LC lc;                     //!< Link control as named for the network.
            uint8_t controlByte;                //!< Message header control byte.
            network::roaming::SUID talker;      //!< Talker named in the talker SUID field; all zero when none.
        };

        /**
         * @brief Initializes a new instance of the AirNetwork class (peer 1).
         */
        AirNetwork() : network::Network("127.0.0.1", 1U, 0U, 1U, "test", true, false, true, true, true, true,
                true, true, false, false, false, false, false),
            m_sinkFd(-1),
            m_ldu1Writes(),
            m_pduWrites(0U)
        {
            m_dmrEnabled = false;
            m_p25Enabled = true;
            m_nxdnEnabled = false;
            m_analogEnabled = false;
        }
        /**
         * @brief Finalizes a instance of the AirNetwork class.
         */
        ~AirNetwork() override
        {
            if (m_sinkFd >= 0) {
                ::close(m_sinkFd);
            }
        }

        /**
         * @brief Binds a loopback sink, aims the network at it and marks it running and capable of home identities.
         * @param roaming Flag indicating P25 roaming and unit call control are negotiated (a control channel).
         * @returns bool True if the network is ready, otherwise false.
         */
        bool activate(bool roaming)
        {
            m_sinkFd = ::socket(AF_INET, SOCK_DGRAM, 0);
            sockaddr_in addr = {};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            socklen_t addrLen = sizeof(addr);
            if (m_sinkFd < 0 || ::bind(m_sinkFd, (sockaddr*)&addr, sizeof(addr)) != 0 ||
                ::getsockname(m_sinkFd, (sockaddr*)&addr, &addrLen) != 0) {
                return false;
            }
            if (network::udp::Socket::lookup("127.0.0.1", ntohs(addr.sin_port), m_addr, m_addrLen) != 0) {
                return false;
            }
            if (!m_socket->open(m_addr.ss_family)) {
                return false;
            }

            m_enabled = true;
            m_status = network::NET_STAT_RUNNING;
            m_masterP25Capable = true;
            if (roaming) {
                m_p25RoamingActive = true;
                m_masterP25NetId = 0xBB800U;
                m_masterP25SysId = 0x001U;
                m_masterP25UnitCall = true;
            }

            return true;
        }

        /**
         * @brief Marks the master as carrying the talker SUID field (RPTC ACK bit 2).
         */
        void carryTalkerSuid() { m_masterP25TalkerSuid = true; }
        /**
         * @brief Queues a P25 voice frame from the FNE into the receive buffer.
         * @param control Link control carried by the message header and voice frames.
         * @param duid LDU1 or LDU2.
         * @param controlByte Message header control byte.
         * @param talker Optional talker written to the talker SUID field; nullptr leaves the packet pad zero.
         */
        void queueVoice(const p25::lc::LC& control, p25::defines::DUID::E duid, uint8_t controlByte,
            const network::roaming::SUID* talker = nullptr)
        {
            p25::data::LowSpeedData lsd;
            uint32_t length = 0U;
            UInt8Array message = duid == p25::defines::DUID::LDU1 ?
                createP25_LDU1Message(length, control, lsd, CAL_LDU1, p25::defines::FrameType::DATA_UNIT, controlByte) :
                createP25_LDU2Message(length, control, lsd, CAL_LDU2, controlByte);
            REQUIRE(message != nullptr);
            REQUIRE(length > 0U);
            if (talker != nullptr) {
                REQUIRE(writeP25TalkerSuid(message.get(), length, *talker));
            }

            if (length >= 254U) {
                const uint8_t marker = 254U;
                const uint8_t remainder = static_cast<uint8_t>(length - 254U);
                m_rxP25Data.addData(&marker, 1U);
                m_rxP25Data.addData(&remainder, 1U);
            }
            else {
                const uint8_t frameLength = static_cast<uint8_t>(length);
                m_rxP25Data.addData(&frameLength, 1U);
            }
            m_rxP25Data.addData(message.get(), length);
        }

        /**
         * @brief Records a P25 LDU1 write before sending it.
         * @param control Link control for the LDU1.
         * @param lsd Low speed data.
         * @param data Encoded LDU1 data.
         * @param frameType Frame type.
         * @param controlByte Network control byte.
         * @returns bool True, if the frame was sent; otherwise, false.
         */
        bool writeP25LDU1(const p25::lc::LC& control, const p25::data::LowSpeedData& lsd, const uint8_t* data,
            p25::defines::FrameType::E frameType, uint8_t controlByte = 0U) override
        {
            m_ldu1Writes.push_back(LDU1Write{ control, controlByte, network::roaming::SUID() });
            return network::Network::writeP25LDU1(control, lsd, data, frameType, controlByte);
        }

        /**
         * @brief Records a P25 LDU1 written with the talker SUID field before sending it.
         * @param duid LDU1, LDU2 or TDU.
         * @param control Link control for the frame.
         * @param lsd Low speed data.
         * @param data Encoded LDU data.
         * @param frameType Frame type.
         * @param controlByte Network control byte.
         * @param talker Talker named in the field.
         * @returns bool True, if the frame was sent; otherwise, false.
         */
        bool writeP25VoiceTalker(p25::defines::DUID::E duid, const p25::lc::LC& control, const p25::data::LowSpeedData& lsd,
            const uint8_t* data, p25::defines::FrameType::E frameType, uint8_t controlByte, const network::roaming::SUID& talker) override
        {
            if (duid == p25::defines::DUID::LDU1) {
                m_ldu1Writes.push_back(LDU1Write{ control, controlByte, talker });
            }
            return network::Network::writeP25VoiceTalker(duid, control, lsd, data, frameType, controlByte, talker);
        }

        /**
         * @brief Counts a P25 PDU block written to the network before sending it.
         * @param header PDU data header.
         * @param currentBlock Current block index.
         * @param data PDU block data.
         * @param len Length of PDU block data.
         * @param lastBlock Flag indicating whether this is the last block of PDU data.
         * @returns bool True, if the block was sent; otherwise, false.
         */
        bool writeP25PDU(const p25::data::DataHeader& header, const uint8_t currentBlock, const uint8_t* data,
            const uint32_t len, bool lastBlock) override
        {
            m_pduWrites++;
            return network::Network::writeP25PDU(header, currentBlock, data, len, lastBlock);
        }

        /**
         * @brief Gets the number of PDU blocks the host wrote to the network.
         * @returns uint32_t Number of PDU blocks.
         */
        uint32_t pduWrites() const { return m_pduWrites; }

        /**
         * @brief Gets the LDU1s the host wrote to the network, in order.
         * @returns const std::vector<LDU1Write>& Recorded writes.
         */
        const std::vector<LDU1Write>& ldu1Writes() const { return m_ldu1Writes; }

    private:
        int m_sinkFd;                           //!< Loopback sink socket (never read).
        std::vector<LDU1Write> m_ldu1Writes;    //!< LDU1s written to the network.
        uint32_t m_pduWrites;                   //!< PDU blocks written to the network.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Duplex P25 host of site $BB800.$001 with a network and the roaming WUID pool $E00000 - $E000FF.
     * @ingroup host_p25
     */
    class AirP25Harness {
    public:
        /**
         * @brief Initializes a new instance of the AirP25Harness class.
         * @param authoritative Flag indicating the host is an authoritative control channel (otherwise a voice
         *  channel that learns each call from its permit).
         */
        explicit AirP25Harness(bool authoritative) :
            m_rpc("127.0.0.1", 1U, 0U, "test", false),
            m_modem(new AirModemPort(), false, false, false, false, false, false, 0U, 0U, 0U, 1024U, 4096U, 1024U,
                true, true, false, false, false, false),
            m_chLookup(),
            m_ridLookup("", 0U, false, false),
            m_ridAliasLookup("", 0U, false),
            m_tidLookup("", 0U, false, false),
            m_idenLookup("", 0U),
            m_rssiMapper(),
            m_network(),
            m_control(nullptr)
        {
            g_RPC = &m_rpc;
            m_modem.setModeParams(false, true, false);
            m_ridAliasLookup.clear();
            m_control = new p25::Control(authoritative, 0x293U, 1U, 4096U, &m_modem, &m_network, 5U, 2U, true, &m_chLookup,
                &m_ridLookup, &m_ridAliasLookup, &m_tidLookup, &m_idenLookup, &m_rssiMapper, false, false, false, true, true);
            REQUIRE(m_network.activate(authoritative));
            HostTestHooks::p25SetSiteData(*m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
            REQUIRE(HostTestHooks::p25ConfigureRoaming(*m_control, true, {}, POOL_START, POOL_END, authoritative));
            HostTestHooks::p25SetRFPDUPacing(*m_control, 0U);
            drainFrames();
        }
        /**
         * @brief Finalizes a instance of the AirP25Harness class.
         */
        ~AirP25Harness()
        {
            delete m_control;
            g_RPC = nullptr;
        }

        /**
         * @brief Assigns a WUID to a roaming SU.
         * @param netId Home WACN ID.
         * @param sysId Home System ID.
         * @param unitId Home Unit ID.
         * @returns uint32_t Assigned WUID.
         */
        uint32_t serveRoamer(uint32_t netId, uint32_t sysId, uint32_t unitId)
        {
            const p25::lookups::P25WuidLookup::SUID suid = { netId, sysId, unitId };
            const uint32_t wuid = HostTestHooks::p25WuidLookup(*m_control)->allocate(suid);
            REQUIRE(wuid != 0U);
            return wuid;
        }

        /**
         * @brief Drains and discards every queued RF frame.
         */
        void drainFrames()
        {
            uint8_t frame[p25::defines::P25_PDU_FRAME_LENGTH_BYTES + 2U];
            while (m_control->getFrame(frame) > 0U) {
                /* stub */
            }
        }

        network::NetRPC m_rpc;                  //!< RPC stub required by the controller.
        modem::Modem m_modem;                   //!< Modem over the accepting port.
        lookups::ChannelLookup m_chLookup;      //!< RF channel lookup.
        lookups::RadioIdLookup m_ridLookup;     //!< Radio ID lookup.
        lookups::RadioAliasLookup m_ridAliasLookup; //!< Radio alias lookup.
        lookups::TalkgroupRulesLookup m_tidLookup; //!< Talkgroup rules lookup.
        lookups::IdenTableLookup m_idenLookup;  //!< Identity table lookup.
        lookups::RSSIInterpolator m_rssiMapper; //!< RSSI mapper.
        AirNetwork m_network;                   //!< Network.
        p25::Control* m_control;                //!< P25 controller.
    };

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Extracts the link control word of an aired LDU1 as sent: the 9 link control octets followed by the 9
     *  RS(24,12,13) parity octets, taken from the information bits of the 24 Hamming (10,6,3) codewords.
     * @param[in] ldu1 LDU1 frame (sync onward).
     * @returns std::vector<uint8_t> The 18 octets.
     */
    std::vector<uint8_t> ldu1LinkControlWord(const uint8_t* ldu1)
    {
        // bit ranges of the six groups of four codewords between the voice frames (as LC::decodeLDU1 reads them)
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
     * @brief Drains queued RF frames and returns the link control word of every aired LDU1.
     * @param control P25 controller.
     * @returns std::vector<std::vector<uint8_t>> Link control words (ldu1LinkControlWord()) in queue order.
     */
    std::vector<std::vector<uint8_t>> drainLDU1Words(p25::Control& control)
    {
        std::vector<std::vector<uint8_t>> words;
        uint8_t frame[p25::defines::P25_PDU_FRAME_LENGTH_BYTES + 2U];
        uint32_t len = 0U;
        while ((len = control.getFrame(frame)) > 0U) {
            if (frame[0U] == modem::TAG_EOT || len != p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U) {
                continue;
            }

            p25::NID nid(0x293U);
            if (!nid.decode(frame + 2U) || nid.getDUID() != p25::defines::DUID::LDU1) {
                continue;
            }

            words.push_back(ldu1LinkControlWord(frame + 2U));
        }

        return words;
    }

    /**
     * @brief Drains queued RF frames and returns every trunking block, as sent (12 octets with the CRC).
     * @param control P25 controller.
     * @returns std::vector<std::vector<uint8_t>> Trunking blocks in queue order.
     */
    std::vector<std::vector<uint8_t>> drainTSBKs(p25::Control& control)
    {
        using namespace p25::defines;

        std::vector<std::vector<uint8_t>> tsbks;
        uint8_t frame[P25_PDU_FRAME_LENGTH_BYTES + 2U];
        uint32_t len = 0U;
        while ((len = control.getFrame(frame)) > 0U) {
            if (frame[0U] == modem::TAG_EOT || len != P25_TSDU_FRAME_LENGTH_BYTES + 2U) {
                continue;
            }

            uint8_t fec[P25_TSBK_FEC_LENGTH_BYTES];
            ::memset(fec, 0x00U, sizeof(fec));
            p25::P25Utils::decode(frame + 2U, fec, 114U, 318U);
            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            ::memset(raw, 0x00U, sizeof(raw));
            edac::Trellis trellis;
            if (trellis.decode12(fec, raw)) {
                tsbks.push_back(std::vector<uint8_t>(raw, raw + P25_TSBK_LENGTH_BYTES));
            }
        }

        return tsbks;
    }

    /**
     * @brief Drains queued RF frames and returns the header block and data blocks of the first multiple block packet
     *  carrying the given alternate trunking opcode, as sent (with the header and packet CRCs).
     * @param control P25 controller.
     * @param opcode Alternate multiple block trunking opcode (header octet 7, b5-b0).
     * @param dataBlocks Number of data blocks the packet carries.
     * @returns std::vector<uint8_t> The header and data block octets (12 per block), or empty when no such packet was
     *  aired.
     */
    std::vector<uint8_t> drainAMBT(p25::Control& control, uint8_t opcode, uint32_t dataBlocks = 2U)
    {
        using namespace p25::defines;

        std::vector<uint8_t> found;
        uint8_t frame[P25_PDU_FRAME_LENGTH_BYTES + 2U];
        uint32_t len = 0U;
        while ((len = control.getFrame(frame)) > 0U) {
            if (frame[0U] == modem::TAG_EOT || len == P25_TSDU_FRAME_LENGTH_BYTES + 2U || !found.empty()) {
                continue;
            }

            uint8_t pdu[P25_PDU_FRAME_LENGTH_BYTES];
            ::memset(pdu, 0x00U, sizeof(pdu));
            const uint32_t bits = p25::P25Utils::decode(frame + 2U, pdu, 0U, (len - 2U) * 8U);
            if (bits < P25_PREAMBLE_LENGTH_BITS + ((dataBlocks + 1U) * P25_PDU_FEC_LENGTH_BITS)) {
                continue;
            }

            std::vector<uint8_t> octets;
            edac::Trellis trellis;
            for (uint32_t block = 0U; block < dataBlocks + 1U; block++) {
                uint8_t fec[P25_PDU_FEC_LENGTH_BYTES];
                ::memset(fec, 0x00U, sizeof(fec));
                Utils::getBitRange(pdu, fec, P25_PREAMBLE_LENGTH_BITS + (block * P25_PDU_FEC_LENGTH_BITS), P25_PDU_FEC_LENGTH_BITS);
                uint8_t raw[P25_PDU_UNCONFIRMED_LENGTH_BYTES];
                ::memset(raw, 0x00U, sizeof(raw));
                REQUIRE(trellis.decode12(fec, raw));
                octets.insert(octets.end(), raw, raw + P25_PDU_UNCONFIRMED_LENGTH_BYTES);
            }

            if ((octets[7U] & 0x3FU) == opcode) {
                found = octets;
            }
        }

        return found;
    }

    /**
     * @brief Finds the first trunking block with the given opcode.
     * @param tsbks Trunking blocks.
     * @param opcode Opcode (octet 0, b5-b0).
     * @returns const std::vector<uint8_t>* The block, or nullptr when none was aired.
     */
    const std::vector<uint8_t>* findTSBK(const std::vector<std::vector<uint8_t>>& tsbks, uint8_t opcode)
    {
        for (const std::vector<uint8_t>& tsbk : tsbks) {
            if ((tsbk[0U] & 0x3FU) == opcode) {
                return &tsbk;
            }
        }

        return nullptr;
    }

    /**
     * @brief Sets an unsigned field of a permit request.
     * @param req Permit request.
     * @param key Field name.
     * @param value Field value.
     */
    void setPermitField(json::object& req, const char* key, uint32_t value)
    {
        req[key].set<uint32_t>(value);
    }

    /**
     * @brief Builds a Group Affiliation Query Response as an SU sends it (TIA-102.AABC-E 6.1.8).
     * @param srcId Source Address.
     * @param anncId Announcement Group Address.
     * @param groupId Group Address.
     * @param[out] raw Trunking block (12 octets).
     */
    void buildGroupAffQueryResponse(uint32_t srcId, uint16_t anncId, uint16_t groupId, uint8_t* raw)
    {
        ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
        raw[0U] = 0x80U | p25::defines::TSBKO::ISP_GRP_AFF_Q_RSP;                  // LB, opcode %101001
        raw[1U] = p25::defines::MFG_STANDARD;
        SET_UINT16(anncId, raw, 3U);                                               // Announcement Group Address
        SET_UINT16(groupId, raw, 5U);                                              // Group Address
        SET_UINT24(srcId, raw, 7U);                                                // Source Address
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    }

    /**
     * @brief Plays network group voice to the talkgroup and returns the link control words of the aired LDU1s.
     * @param harness Voice channel harness permitted for the talkgroup.
     * @param srcId Source the FNE names (a home Unit ID when flagged NET_CTRL_SRC_SUID).
     * @param netId WACN ID of the message header (0 for none).
     * @param sysId System ID of the message header (0 for none).
     * @param controlByte Message header control byte.
     * @param superframes Number of LDU1 and LDU2 pairs.
     * @param talker Optional talker written to the talker SUID field of every frame.
     * @param dstId Group the FNE names (a home Group ID when flagged NET_CTRL_DST_SUID).
     * @param lateEntry Flag indicating the call is joined late: the first frame received is an LDU2.
     * @returns std::vector<std::vector<uint8_t>> Link control words of the aired LDU1s.
     */
    std::vector<std::vector<uint8_t>> airGroupCall(AirP25Harness& harness, uint32_t srcId, uint32_t netId, uint32_t sysId,
        uint8_t controlByte, uint32_t superframes, const network::roaming::SUID* talker = nullptr, uint32_t dstId = TALKGROUP,
        bool lateEntry = false)
    {
        using namespace p25::defines;

        p25::lc::LC lc;
        lc.setLCO(LCO::GROUP);
        lc.setMFId(MFG_STANDARD);
        lc.setGroup(true);
        lc.setSrcId(srcId);
        lc.setDstId(dstId);
        lc.setNetId(netId);
        lc.setSysId(sysId);
        if (lateEntry) {
            harness.m_network.queueVoice(lc, DUID::LDU2, controlByte, talker);
            HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        }
        for (uint32_t i = 0U; i < superframes; i++) {
            harness.m_network.queueVoice(lc, DUID::LDU1, controlByte, talker);
            HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
            harness.m_network.queueVoice(lc, DUID::LDU2, controlByte, talker);
            HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        }

        REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
        return drainLDU1Words(*harness.m_control);
    }

    /**
     * @brief Builds an RF LDU1 frame of the 1011 Hz test pattern carrying the given link control.
     * @param harness Harness whose NAC stamps the frame.
     * @param lc Link control.
     * @param[out] frame Frame with the leading tag and control byte (P25_LDU_FRAME_LENGTH_BYTES + 2 octets).
     */
    void buildRFLDU1(AirP25Harness& harness, p25::lc::LC& lc, uint8_t* frame)
    {
        frame[0U] = modem::TAG_DATA;
        frame[1U] = 0x01U;
        ::memcpy(frame + 2U, CAL_LDU1, p25::defines::P25_LDU_FRAME_LENGTH_BYTES);
        lc.encodeLDU1(frame + 2U);
        HostTestHooks::p25StampRFFrameNID(*harness.m_control, frame, p25::defines::DUID::LDU1);
    }

    /**
     * @brief Builds an RF LDU2 frame of the 1011 Hz test pattern.
     * @param harness Harness whose NAC stamps the frame.
     * @param[out] frame Frame with the leading tag and control byte (P25_LDU_FRAME_LENGTH_BYTES + 2 octets).
     */
    void buildRFLDU2(AirP25Harness& harness, uint8_t* frame)
    {
        frame[0U] = modem::TAG_DATA;
        frame[1U] = 0x01U;
        ::memcpy(frame + 2U, CAL_LDU2, p25::defines::P25_LDU_FRAME_LENGTH_BYTES);
        HostTestHooks::p25StampRFFrameNID(*harness.m_control, frame, p25::defines::DUID::LDU2);
    }
    /**
     * @brief Flips two bits of the link control codewords of an RF LDU1 so that the Hamming (10,6,3) decode
     *  miscorrects one codeword and RS(24,12,13) has to repair the word, leaving the decoded link control as built
     *  with a nonzero FEC error count.
     * @param[in,out] frame Frame with the leading tag and control byte (P25_LDU_FRAME_LENGTH_BYTES + 2 octets).
     * @returns bool True if a corrupting bit pair was found; otherwise, false.
     */
    bool corruptLDU1LC(uint8_t* frame)
    {
        uint8_t trial[p25::defines::P25_LDU_FRAME_LENGTH_BYTES];
        for (uint32_t bit = 412U; bit < 428U; bit++) {
            ::memcpy(trial, frame + 2U, sizeof(trial));
            for (const uint32_t flip : { bit, bit + 1U }) {
                const bool value = READ_BIT(trial, flip) != 0U;
                WRITE_BIT(trial, flip, !value);
            }

            p25::lc::LC probe;
            if (probe.decodeLDU1(trial) && probe.getFECErrs() > 0) {
                ::memcpy(frame + 2U, trial, sizeof(trial));
                return true;
            }
        }

        return false;
    }

    /**
     * @brief Represents a data PDU as aired: its header block and data blocks.
     * @ingroup host_p25
     */
    struct AirPDU {
        std::vector<uint8_t> header;                    //!< Header block (12 octets with the CRC).
        std::vector<std::vector<uint8_t>> blocks;       //!< Data blocks (18 octets each, rate 3/4 trellis).
    };

    /**
     * @brief Drains queued RF frames and returns every data PDU, as sent.
     * @param control P25 controller.
     * @returns std::vector<AirPDU> Data PDUs in queue order.
     */
    std::vector<AirPDU> drainDataPDUs(p25::Control& control)
    {
        using namespace p25::defines;
        std::vector<AirPDU> pdus;
        uint8_t frame[P25_PDU_FRAME_LENGTH_BYTES + 2U];
        uint32_t len = 0U;

        // a native modem holds back every PDU after the first until the pacing guard runs out; clock it so each one is aired
        for (uint32_t pass = 0U; pass < 16U; pass++) {
            while ((len = control.getFrame(frame)) > 0U) {
                if (frame[0U] == modem::TAG_EOT || len == P25_TSDU_FRAME_LENGTH_BYTES + 2U) {
                    continue;
                }

                uint8_t pdu[P25_PDU_FRAME_LENGTH_BYTES];
                ::memset(pdu, 0x00U, sizeof(pdu));
                const uint32_t bits = p25::P25Utils::decode(frame + 2U, pdu, 0U, (len - 2U) * 8U);
                if (bits < P25_PREAMBLE_LENGTH_BITS + P25_PDU_FEC_LENGTH_BITS) {
                    continue;
                }

                AirPDU aired;
                edac::Trellis trellis;
                const uint32_t blocks = (bits - P25_PREAMBLE_LENGTH_BITS) / P25_PDU_FEC_LENGTH_BITS;
                for (uint32_t block = 0U; block < blocks; block++) {
                    uint8_t fec[P25_PDU_FEC_LENGTH_BYTES];
                    ::memset(fec, 0x00U, sizeof(fec));
                    Utils::getBitRange(pdu, fec, P25_PREAMBLE_LENGTH_BITS + (block * P25_PDU_FEC_LENGTH_BITS), P25_PDU_FEC_LENGTH_BITS);
                    uint8_t raw[P25_PDU_CONFIRMED_LENGTH_BYTES];
                    ::memset(raw, 0x00U, sizeof(raw));
                    if (block == 0U) {
                        REQUIRE(trellis.decode12(fec, raw));
                        aired.header.assign(raw, raw + P25_PDU_UNCONFIRMED_LENGTH_BYTES);
                    }
                    else {
                        REQUIRE(trellis.decode34(fec, raw));
                        aired.blocks.push_back(std::vector<uint8_t>(raw, raw + P25_PDU_CONFIRMED_LENGTH_BYTES));
                    }
                }

                pdus.push_back(aired);
            }
            if (!HostTestHooks::p25RFPDUPaced(control)) {
                break;
            }

            HostTestHooks::p25ClockData(control, 1000U);
        }

        return pdus;
    }

} // namespace

TEST_CASE("P25 independent RS(24,12,13) parity reproduces the 1011 Hz test pattern LDU1", "[p25][roaming][air][conformance]")
{
    // the test pattern carries LC 00 00 00 00 00 01 00 00 01 (group voice, talkgroup 1, source 1); its parity octets
    //  as aired are the ones the independent computation gives for those nine octets
    const std::vector<uint8_t> expected = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U, 0x01U,
        0xB5U, 0x75U, 0x2DU, 0xA0U, 0x12U, 0xEBU, 0x4FU, 0xE0U, 0x96U };
    CHECK(ldu1LinkControlWord(CAL_LDU1) == expected);
}

TEST_CASE("P25 explicit unit-to-unit voice channel grant names the receive channel as TIA-102.AABC-E 2.3.9 defines",
    "[p25][host][roaming][air][conformance][u2u][grant]")
{
    using namespace p25::defines;

    const AirSiteDataGuard siteDataGuard;
    AirP25Harness harness(true);
    HostTestHooks::p25ConfigureU2U(*harness.m_control, false);

    // own unit 1001 ($0003E9) calls roamer $BB800.$002.2002 ($0007D2), which holds WUID $E00000 here
    const uint32_t wuid = harness.serveRoamer(0xBB800U, 0x002U, 2002U);
    REQUIRE(wuid == POOL_START);
    HostTestHooks::p25RegisterUnit(*harness.m_control, 1001U);
    HostTestHooks::p25RegisterUnit(*harness.m_control, wuid);

    p25::UnitParty own;
    own.address = 1001U;
    own.suid = network::roaming::SUID{ 0xBB800U, 0x001U, 1001U };
    p25::UnitParty roamer;
    roamer.address = wuid;
    roamer.wuid = true;
    roamer.foreign = true;
    roamer.suid = network::roaming::SUID{ 0xBB800U, 0x002U, 2002U };

    /*
    ** UU_V_CH_GRANT_EXP (AABC-E 4.2.5.2), service options $04 (priority 4).
    **  Header block: octet 0 = %0 AN=0 IO=1 %10111 = $37; octet 1 = %11 SAP 61 = $FD; octet 2 MFID $00;
    **   octets 3-5 Source Address 1001 = 00 03 E9; octet 6 = %1 blocks to follow 2 = $82; octet 7 = %00 opcode
    **   %000100 = $04; octet 8 service options $04; octet 9 Target WACN ID b19-b12 = $BB; octets 10-11 header CRC.
    **  First data block: octets 0-2 Source WACN ID $BB800 and System ID b11-b8 = BB 80 00; octet 3 System ID b7-b0
    **   = 01; octets 4-6 Source ID 1001 = 00 03 E9; octets 7-9 Target Address $E00000 = E0 00 00; octets 10-11
    **   Channel (T).
    **  Last data block: octets 0-1 Channel (R); octet 2 Target WACN ID b11-b4 = $80; octet 3 WACN ID b3-b0 and
    **   System ID b11-b8 = 00; octet 4 System ID b7-b0 = 02; octets 5-7 Target ID 2002 = 00 07 D2; octets 8-11
    **   packet CRC over the 20 preceding data octets.
    */
    SECTION("Implicit_Channel_Receive_Channel_Is_FFFF") {
        // identifier 1, channel 1, whose receive frequency the identifier's transmit offset implies: Channel (T) is
        //  $1001 and Channel (R) is $FFFF, which tells the SU to ignore it and use implicit channel signaling
        //  (before the fix Channel (R) repeated Channel (T), $1001)
        //  The abbreviated grant serves two parties with addresses here on such a channel, so the called SU is the
        //  same unit of $BB800.$002 not registered here (Target Address 0, octets 7-9 of the first data block = 00 00
        //  00), which only the extended grant can name.
        harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
        REQUIRE(harness.m_chLookup.initializeRFCh(1U));
        p25::UnitParty remote;
        remote.foreign = true;
        remote.suid = network::roaming::SUID{ 0xBB800U, 0x002U, 2002U };
        REQUIRE(HostTestHooks::p25WriteUnitGrant(*harness.m_control, own, remote, 0x04U));

        const std::vector<uint8_t> expected = {
            0x37U, 0xFDU, 0x00U, 0x00U, 0x03U, 0xE9U, 0x82U, 0x04U, 0x04U, 0xBBU, 0x6FU, 0xB0U,
            0xBBU, 0x80U, 0x00U, 0x01U, 0x00U, 0x03U, 0xE9U, 0x00U, 0x00U, 0x00U, 0x10U, 0x01U,
            0xFFU, 0xFFU, 0x80U, 0x00U, 0x02U, 0x00U, 0x07U, 0xD2U, 0x2EU, 0xE7U, 0x1DU, 0x0DU };
        CHECK(drainAMBT(*harness.m_control, TSBKO::IOSP_UU_VCH) == expected);
    }

    SECTION("Explicit_Channel_Pair_Receive_Channel_Is_The_Pair") {
        // transmit identifier 1 channel 1 ($1001) paired with receive identifier 2 channel $010 ($2010); an explicit
        //  pair always takes the extended grant, here naming the roamer by its WUID (octets 7-9 = E0 00 00)
        harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, 2U, 0x010U, "", 0U, ""));
        REQUIRE(harness.m_chLookup.initializeRFCh(1U));
        REQUIRE(HostTestHooks::p25WriteUnitGrant(*harness.m_control, own, roamer, 0x04U));

        const std::vector<uint8_t> expected = {
            0x37U, 0xFDU, 0x00U, 0x00U, 0x03U, 0xE9U, 0x82U, 0x04U, 0x04U, 0xBBU, 0x6FU, 0xB0U,
            0xBBU, 0x80U, 0x00U, 0x01U, 0x00U, 0x03U, 0xE9U, 0xE0U, 0x00U, 0x00U, 0x10U, 0x01U,
            0x20U, 0x10U, 0x80U, 0x00U, 0x02U, 0x00U, 0x07U, 0xD2U, 0xE6U, 0xB7U, 0xC8U, 0x73U };
        CHECK(drainAMBT(*harness.m_control, TSBKO::IOSP_UU_VCH) == expected);
    }
}

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

/*
** LDU1 link control words below are 9 link control octets followed by 9 RS(24,12,13) parity octets.
**  Group Voice Channel User (AABF-D 7.3.1, LCO 0): octet 0 = P 0, SF 0, LCO 0 = $00; octet 1 MFID $00; octet 2
**   service options $04; octet 3 reserved and S in b0; octets 4-5 Group Address 4001 = 0F A1; octets 6-8 Source
**   Address.
**  Source ID Extension (AABF-D 7.3.32, LCO 9): octet 0 = SF 1, LCO 9 = $49; octet 1 reserved $00; octets 2-3 and
**   octet 4 b7-b4 Network ID; octet 4 b3-b0 and octet 5 System ID; octets 6-8 Source ID.
**  Unit to Unit Voice Channel User - Extended (AABF-D 7.3.29, LCO 10): octet 0 = SF 1, LCO 10 = $4A; octet 1
**   reserved and S in b0 = $01; octet 2 service options $04; octets 3-5 Target Address; octets 6-8 Source ID.
*/

/** @brief LCO 0, S = 1, source address WUID $E00000: 00 00 04 01 0F A1 E0 00 00. */
static const std::vector<uint8_t> GROUP_USER_S_WUID = { 0x00U, 0x00U, 0x04U, 0x01U, 0x0FU, 0xA1U, 0xE0U, 0x00U, 0x00U,
    0xFDU, 0x83U, 0xF1U, 0x91U, 0x5BU, 0x9AU, 0xB0U, 0x96U, 0x7EU };
/** @brief LCO 0, S = 0, source address WUID $E00000 (as aired before the fix): 00 00 04 00 0F A1 E0 00 00. */
static const std::vector<uint8_t> GROUP_USER_NO_S_WUID = { 0x00U, 0x00U, 0x04U, 0x00U, 0x0FU, 0xA1U, 0xE0U, 0x00U, 0x00U,
    0xBDU, 0x0CU, 0x0CU, 0x54U, 0x2CU, 0xB4U, 0xBDU, 0x62U, 0x58U };
/** @brief LCO 9 for SUID $BB800.$002.1001 ($0003E9): 49 00 BB 80 00 02 00 03 E9. */
static const std::vector<uint8_t> EXT_BB800_002_1001 = { 0x49U, 0x00U, 0xBBU, 0x80U, 0x00U, 0x02U, 0x00U, 0x03U, 0xE9U,
    0xB1U, 0xB0U, 0x79U, 0xBBU, 0x0FU, 0x03U, 0x77U, 0x73U, 0x99U };
/** @brief LCO 9 for SUID $BB801.$001.1001: 49 00 BB 80 10 01 00 03 E9. */
static const std::vector<uint8_t> EXT_BB801_001_1001 = { 0x49U, 0x00U, 0xBBU, 0x80U, 0x10U, 0x01U, 0x00U, 0x03U, 0xE9U,
    0x44U, 0xC7U, 0xA6U, 0x8EU, 0x38U, 0xCDU, 0xAEU, 0x5AU, 0x52U };
/** @brief LCO 0, S = 0, source address own unit 2001 ($0007D1): 00 00 04 00 0F A1 00 07 D1. */
static const std::vector<uint8_t> GROUP_USER_HOME_2001 = { 0x00U, 0x00U, 0x04U, 0x00U, 0x0FU, 0xA1U, 0x00U, 0x07U, 0xD1U,
    0x33U, 0x92U, 0x3AU, 0x39U, 0xA9U, 0x6FU, 0xD1U, 0x2EU, 0xE7U };

TEST_CASE("P25 network group voice of a talker of another Home system carries the Source ID Extension whatever allowExplicitSourceId says",
    "[p25][host][roaming][air][conformance][voice][explicit-source]")
{
    const AirSiteDataGuard siteDataGuard;

    for (const bool allow : { false, true }) {
        INFO("allowExplicitSourceId " << allow);

        SECTION(allow ? "Same_WACN_Other_System_Option_On" : "Same_WACN_Other_System_Option_Off") {
            // roamer $BB800.$002.1001 with WUID $E00000 here: every voice-user LC is flagged S with the WUID as
            //  Source Address and is followed by the extension with the home identity (before the fix, with the
            //  option off, every LDU1 was GROUP_USER_NO_S_WUID)
            AirP25Harness harness(false);
            HostTestHooks::p25SetAllowExplicitSourceId(*harness.m_control, allow);
            harness.m_control->permittedTG(TALKGROUP);
            REQUIRE(harness.serveRoamer(0xBB800U, 0x002U, 1001U) == POOL_START);

            const std::vector<std::vector<uint8_t>> words = airGroupCall(harness, 1001U, 0xBB800U, 0x002U,
                network::NET_CTRL_SRC_SUID, 4U);
            REQUIRE(words.size() == 4U);
            CHECK(words[0U] == GROUP_USER_S_WUID);
            CHECK(words[1U] == EXT_BB800_002_1001);
            CHECK(words[2U] == GROUP_USER_S_WUID);
            CHECK(words[3U] == EXT_BB800_002_1001);
        }

        SECTION(allow ? "Other_WACN_Same_System_ID_Option_On" : "Other_WACN_Same_System_ID_Option_Off") {
            // roamer $BB801.$001.1001: the System ID equals the site's but the WACN ID does not (before the fix no
            //  extension was sent with the option on or off)
            AirP25Harness harness(false);
            HostTestHooks::p25SetAllowExplicitSourceId(*harness.m_control, allow);
            harness.m_control->permittedTG(TALKGROUP);
            REQUIRE(harness.serveRoamer(0xBB801U, 0x001U, 1001U) == POOL_START);

            const std::vector<std::vector<uint8_t>> words = airGroupCall(harness, 1001U, 0xBB801U, 0x001U,
                network::NET_CTRL_SRC_SUID, 4U);
            REQUIRE(words.size() == 4U);
            CHECK(words[0U] == GROUP_USER_S_WUID);
            CHECK(words[1U] == EXT_BB801_001_1001);
            CHECK(words[2U] == GROUP_USER_S_WUID);
            CHECK(words[3U] == EXT_BB801_001_1001);
        }

        SECTION(allow ? "Home_Talker_Unchanged_Option_On" : "Home_Talker_Unchanged_Option_Off") {
            // own unit 2001 in traffic naming no other system: S clear, no extension, as before
            AirP25Harness harness(false);
            HostTestHooks::p25SetAllowExplicitSourceId(*harness.m_control, allow);
            harness.m_control->permittedTG(TALKGROUP);

            const std::vector<std::vector<uint8_t>> words = airGroupCall(harness, 2001U, 0U, 0U, 0U, 4U);
            REQUIRE(words.size() == 4U);
            for (const std::vector<uint8_t>& word : words) {
                CHECK(word == GROUP_USER_HOME_2001);
            }
        }
    }
}

/** @brief LCO 0, S = 1, source address 0 (a talker with no WUID here): 00 00 04 01 0F A1 00 00 00. */
static const std::vector<uint8_t> GROUP_USER_S_ZERO = { 0x00U, 0x00U, 0x04U, 0x01U, 0x0FU, 0xA1U, 0x00U, 0x00U, 0x00U,
    0xCCU, 0xF4U, 0xA3U, 0x2DU, 0xFFU, 0xA1U, 0x51U, 0x66U, 0xD7U };
/** @brief LCO 0, S = 0, source address 0 (a talker of a third system not named): 00 00 04 00 0F A1 00 00 00. */
static const std::vector<uint8_t> GROUP_USER_NO_S_ZERO = { 0x00U, 0x00U, 0x04U, 0x00U, 0x0FU, 0xA1U, 0x00U, 0x00U, 0x00U,
    0x8CU, 0x7BU, 0x5EU, 0xE8U, 0x88U, 0x8FU, 0x5CU, 0x92U, 0xF1U };

TEST_CASE("P25 network group voice of a third-system talker named in the talker SUID field carries the Source ID Extension",
    "[p25][host][roaming][air][conformance][voice][explicit-source][talker]")
{
    // site $BB800.$001 serves group $BB800.$004.$01F4 on talkgroup 4001; talker $BB800.$002.1001 is of a third system
    const AirSiteDataGuard siteDataGuard;
    const network::roaming::SUID talker = { 0xBB800U, 0x002U, 1001U };
    const uint32_t HOME_GROUP = 0x01F4U;

    auto setUp = [](AirP25Harness& harness, bool allow) {
        HostTestHooks::p25SetAllowExplicitSourceId(*harness.m_control, allow);
        yaml::Node root;
        REQUIRE(yaml::Parse(root, std::string("roamingGroupMap:\n  - BB800.004.01F4=4001\n")));
        REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], true));
        harness.m_control->permittedTG(TALKGROUP);
    };

    for (const bool allow : { false, true }) {
        INFO("allowExplicitSourceId " << allow);

        SECTION(allow ? "With_WUID_Option_On" : "With_WUID_Option_Off") {
            // S set with the talker's WUID, then the extension with its full SUID, on every LDU1
            AirP25Harness harness(false);
            setUp(harness, allow);
            harness.m_network.carryTalkerSuid();
            REQUIRE(harness.serveRoamer(0xBB800U, 0x002U, 1001U) == POOL_START);

            const std::vector<std::vector<uint8_t>> words = airGroupCall(harness, 0U, 0xBB800U, 0x004U,
                network::NET_CTRL_DST_SUID, 4U, &talker, HOME_GROUP);
            REQUIRE(words.size() == 4U);
            CHECK(words[0U] == GROUP_USER_S_WUID);
            CHECK(words[1U] == EXT_BB800_002_1001);
            CHECK(words[2U] == GROUP_USER_S_WUID);
            CHECK(words[3U] == EXT_BB800_002_1001);
        }

        SECTION(allow ? "Without_WUID_Option_On" : "Without_WUID_Option_Off") {
            // a talker with no WUID here is Source Address 0 with S set
            AirP25Harness harness(false);
            setUp(harness, allow);
            harness.m_network.carryTalkerSuid();

            const std::vector<std::vector<uint8_t>> words = airGroupCall(harness, 0U, 0xBB800U, 0x004U,
                network::NET_CTRL_DST_SUID, 4U, &talker, HOME_GROUP);
            REQUIRE(words.size() == 4U);
            CHECK(words[0U] == GROUP_USER_S_ZERO);
            CHECK(words[1U] == EXT_BB800_002_1001);
            CHECK(words[2U] == GROUP_USER_S_ZERO);
            CHECK(words[3U] == EXT_BB800_002_1001);
        }
    }

    SECTION("Late_Entry") {
        // joined on an LDU2: every LDU1 aired still carries the dual word
        AirP25Harness harness(false);
        setUp(harness, false);
        harness.m_network.carryTalkerSuid();
        REQUIRE(harness.serveRoamer(0xBB800U, 0x002U, 1001U) == POOL_START);

        const std::vector<std::vector<uint8_t>> words = airGroupCall(harness, 0U, 0xBB800U, 0x004U,
            network::NET_CTRL_DST_SUID, 4U, &talker, HOME_GROUP, true);
        REQUIRE(words.size() == 4U);
        CHECK(words[0U] == GROUP_USER_S_WUID);
        CHECK(words[1U] == EXT_BB800_002_1001);
        CHECK(words[2U] == GROUP_USER_S_WUID);
        CHECK(words[3U] == EXT_BB800_002_1001);
    }

    SECTION("Field_Ignored_When_Not_Negotiated") {
        // a master that did not answer with the field bit: the talker stays source 0 with S clear, as before
        AirP25Harness harness(false);
        setUp(harness, false);
        REQUIRE(harness.serveRoamer(0xBB800U, 0x002U, 1001U) == POOL_START);

        const std::vector<std::vector<uint8_t>> words = airGroupCall(harness, 0U, 0xBB800U, 0x004U,
            network::NET_CTRL_DST_SUID, 4U, &talker, HOME_GROUP);
        REQUIRE(words.size() == 4U);
        for (const std::vector<uint8_t>& word : words) {
            CHECK(word == GROUP_USER_NO_S_ZERO);
        }
    }

    SECTION("Field_Naming_The_Group_Home_Or_This_System_Ignored") {
        // the group's home names its own talkers in the header, and this system's units are named by Unit ID
        for (const network::roaming::SUID& named : { network::roaming::SUID{ 0xBB800U, 0x004U, 1001U },
                network::roaming::SUID{ 0xBB800U, 0x001U, 1001U } }) {
            AirP25Harness harness(false);
            setUp(harness, false);
            harness.m_network.carryTalkerSuid();

            const std::vector<std::vector<uint8_t>> words = airGroupCall(harness, 0U, 0xBB800U, 0x004U,
                network::NET_CTRL_DST_SUID, 2U, &named, HOME_GROUP);
            REQUIRE(words.size() == 2U);
            for (const std::vector<uint8_t>& word : words) {
                CHECK(word == GROUP_USER_NO_S_ZERO);
            }
        }
    }

    SECTION("Field_Ignored_Beside_A_Named_Source") {
        // a source the header names keeps its own identity: an own unit on a group of this system is unchanged
        AirP25Harness harness(false);
        setUp(harness, false);
        harness.m_network.carryTalkerSuid();

        const std::vector<std::vector<uint8_t>> words = airGroupCall(harness, 2001U, 0U, 0U, 0U, 2U, &talker);
        REQUIRE(words.size() == 2U);
        for (const std::vector<uint8_t>& word : words) {
            CHECK(word == GROUP_USER_HOME_2001);
        }
    }
}

TEST_CASE("P25 network voice of a talker of another Home system is never aired with S clear in a signaling slot",
    "[p25][host][roaming][air][conformance][voice][explicit-source]")
{
    const AirSiteDataGuard siteDataGuard;
    AirP25Harness harness(false);
    harness.m_control->permittedTG(TALKGROUP);
    REQUIRE(harness.serveRoamer(0xBB800U, 0x002U, 1001U) == POOL_START);

    // over eight superframes every LDU1 is either the voice-user LC flagged S, immediately followed by the extension,
    //  or a signaling LC that displaced the voice-user LC; the dual word recurs at least once every three LCs
    //  (TIA-102.AABD-B 7.1.5)
    const std::vector<std::vector<uint8_t>> words = airGroupCall(harness, 1001U, 0xBB800U, 0x002U,
        network::NET_CTRL_SRC_SUID, 8U);
    REQUIRE(words.size() == 8U);
    uint32_t sinceDualWord = 0U;
    for (size_t i = 0U; i < words.size(); i++) {
        INFO("LDU1 " << (i + 1U));
        CHECK(words[i] != GROUP_USER_NO_S_WUID);
        if (words[i] == GROUP_USER_S_WUID) {
            REQUIRE(i + 1U < words.size());
            CHECK(words[i + 1U] == EXT_BB800_002_1001);
        }

        if (words[i] == EXT_BB800_002_1001) {
            REQUIRE(i > 0U);
            CHECK(words[i - 1U] == GROUP_USER_S_WUID);
            sinceDualWord = 0U;
        }
        else {
            sinceDualWord++;
            CHECK(sinceDualWord <= 2U);
        }
    }
}

TEST_CASE("P25 network unit-to-unit voice with a party of another Home system uses the extended voice-user LC and the Source ID Extension",
    "[p25][host][roaming][air][conformance][voice][explicit-source][u2u]")
{
    using namespace p25::defines;

    const AirSiteDataGuard siteDataGuard;
    AirP25Harness harness(false);

    // a voice channel permitted for a call between own unit 1001 and roamer $BB800.$002.2002, which holds WUID $E00000
    json::object req = json::object();
    setPermitField(req, "dstId", 1001U);
    setPermitField(req, "srcId", POOL_START);
    bool unitToUnit = true;
    req["unitToUnit"].set<bool>(unitToUnit);
    setPermitField(req, "roamPoolStart", POOL_START);
    setPermitField(req, "roamPoolEnd", POOL_END);
    setPermitField(req, "roamWuid", POOL_START);
    setPermitField(req, "roamNetId", 0xBB800U);
    setPermitField(req, "roamSysId", 0x002U);
    setPermitField(req, "roamUnitId", 2002U);
    REQUIRE(HostTestHooks::p25PermitTG(*harness.m_control, req));

    // plays network unit-to-unit voice and returns the link control words of the aired LDU1s
    auto airCall = [&](uint32_t srcId, uint32_t dstId, uint8_t controlByte) {
        p25::lc::LC lc;
        lc.setLCO(LCO::PRIVATE);
        lc.setMFId(MFG_STANDARD);
        lc.setGroup(false);
        lc.setSrcId(srcId);
        lc.setDstId(dstId);
        lc.setNetId(0xBB800U);
        lc.setSysId(0x002U);
        for (uint32_t i = 0U; i < 4U; i++) {
            harness.m_network.queueVoice(lc, DUID::LDU1, controlByte | network::NET_CTRL_U2U);
            HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
            harness.m_network.queueVoice(lc, DUID::LDU2, controlByte | network::NET_CTRL_U2U);
            HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        }

        REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
        return drainLDU1Words(*harness.m_control);
    };

    SECTION("Roamer_Talks_To_Own_Unit") {
        // LCO 10: target own unit 1001 (00 03 E9), Source ID the roamer's home Unit ID 2002 (00 07 D2), not its WUID;
        //  then LCO 9 with $BB800.$002.2002 (before the fix, with allowExplicitSourceId off, LCO 3 with source $E00000)
        const std::vector<uint8_t> user = { 0x4AU, 0x01U, 0x04U, 0x00U, 0x03U, 0xE9U, 0x00U, 0x07U, 0xD2U,
            0xB1U, 0x51U, 0x92U, 0x0AU, 0xD9U, 0x24U, 0x11U, 0xDBU, 0xD7U };
        const std::vector<uint8_t> ext = { 0x49U, 0x00U, 0xBBU, 0x80U, 0x00U, 0x02U, 0x00U, 0x07U, 0xD2U,
            0x04U, 0xEBU, 0x33U, 0x64U, 0x6BU, 0x2AU, 0x6CU, 0xEBU, 0x5CU };

        const std::vector<std::vector<uint8_t>> words = airCall(2002U, 1001U, network::NET_CTRL_SRC_SUID);
        REQUIRE(words.size() == 4U);
        CHECK(words[0U] == user);
        CHECK(words[1U] == ext);
        CHECK(words[2U] == user);
        CHECK(words[3U] == ext);
    }

    SECTION("Own_Unit_Talks_To_Roamer") {
        // LCO 10: target the roamer's WUID $E00000, Source ID own unit 1001; then LCO 9 with this site's identity
        //  $BB800.$001.1001 (before the fix, with allowExplicitSourceId off, LCO 3 with no extension)
        const std::vector<uint8_t> user = { 0x4AU, 0x01U, 0x04U, 0xE0U, 0x00U, 0x00U, 0x00U, 0x03U, 0xE9U,
            0x97U, 0xB9U, 0xB3U, 0x0CU, 0x21U, 0x29U, 0x63U, 0x2BU, 0xBEU };
        const std::vector<uint8_t> ext = { 0x49U, 0x00U, 0xBBU, 0x80U, 0x00U, 0x01U, 0x00U, 0x03U, 0xE9U,
            0x42U, 0xD2U, 0x48U, 0x75U, 0x7CU, 0xA6U, 0xBFU, 0x0AU, 0x18U };

        const std::vector<std::vector<uint8_t>> words = airCall(1001U, 2002U, network::NET_CTRL_DST_SUID);
        REQUIRE(words.size() == 4U);
        CHECK(words[0U] == user);
        CHECK(words[1U] == ext);
        CHECK(words[2U] == user);
        CHECK(words[3U] == ext);
    }
}

TEST_CASE("P25 RF voice repeats a roaming talker's dual link control word without displacing either part",
    "[p25][host][roaming][air][conformance][voice][explicit-source][rf]")
{
    using namespace p25::defines;

    const AirSiteDataGuard siteDataGuard;

    // feeds superframes whose LDU1s alternate between the two given link controls and returns the aired words
    auto repeat = [](AirP25Harness& harness, p25::lc::LC& user, p25::lc::LC& ext, uint32_t superframes) {
        uint8_t ldu1[P25_LDU_FRAME_LENGTH_BYTES + 2U];
        uint8_t ldu2[P25_LDU_FRAME_LENGTH_BYTES + 2U];
        buildRFLDU2(harness, ldu2);
        std::vector<std::vector<uint8_t>> words;
        for (uint32_t i = 0U; i < superframes; i++) {
            buildRFLDU1(harness, ((i & 1U) == 0U) ? user : ext, ldu1);
            harness.m_control->processFrame(ldu1, sizeof(ldu1));
            harness.m_control->processFrame(ldu2, sizeof(ldu2));

            // drain each superframe so the transmit queue never overflows
            const std::vector<std::vector<uint8_t>> aired = drainLDU1Words(*harness.m_control);
            words.insert(words.end(), aired.begin(), aired.end());
        }

        return words;
    };

    p25::lc::LC ext;
    ext.setLCO(LCO::EXPLICIT_SOURCE_ID);
    ext.setMFId(MFG_STANDARD);
    ext.setNetId(0xBB800U);
    ext.setSysId(0x002U);
    ext.setSrcId(1001U);

    SECTION("Group_Voice") {
        // a control channel carrying voice; a roaming SU with WUID $E00000 sends LCO 0 flagged S and LCO 9
        //  alternately (TIA-102.AABD-B 7.1.5); over twelve superframes every LDU1 is repeated as received, where before
        //  the fix a signaling slot replaced part of the word with RFSS_STS_BCAST
        AirP25Harness harness(true);
        HostTestHooks::p25SetVoiceOnControl(*harness.m_control, true);
        harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
        REQUIRE(harness.m_chLookup.initializeRFCh(1U));
        REQUIRE(harness.serveRoamer(0xBB800U, 0x002U, 1001U) == POOL_START);
        HostTestHooks::p25RegisterUnit(*harness.m_control, POOL_START);
        harness.m_control->affiliations()->groupAff(POOL_START, TALKGROUP);

        p25::lc::LC user;
        user.setLCO(LCO::GROUP);
        user.setMFId(MFG_STANDARD);
        user.setGroup(true);
        user.setPriority(4U);
        user.setExplicitId(true);
        user.setSrcId(POOL_START);
        user.setDstId(TALKGROUP);

        const std::vector<std::vector<uint8_t>> words = repeat(harness, user, ext, 12U);
        REQUIRE(words.size() == 12U);
        for (size_t i = 0U; i < words.size(); i++) {
            INFO("LDU1 " << (i + 1U));
            CHECK(words[i] == (((i & 1U) == 0U) ? GROUP_USER_S_WUID : EXT_BB800_002_1001));
        }
    }

    SECTION("Unit_To_Unit_Voice") {
        // a control channel carrying voice; the roaming SU (home Unit ID 1001) calls own unit 1001 and sends LCO 10
        //  (S = 1) and LCO 9 alternately (AABD-B 7.3.7); octet 1 b0 is repeated as 1 (before the fix it was replaced
        //  by b0 of octet 3, here 0), and neither LC is displaced
        AirP25Harness harness(true);
        HostTestHooks::p25SetVoiceOnControl(*harness.m_control, true);
        harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
        REQUIRE(harness.m_chLookup.initializeRFCh(1U));
        REQUIRE(harness.serveRoamer(0xBB800U, 0x002U, 1001U) == POOL_START);
        HostTestHooks::p25RegisterUnit(*harness.m_control, POOL_START);
        HostTestHooks::p25RegisterUnit(*harness.m_control, 1001U);

        p25::lc::LC user;
        user.setLCO(LCO::PRIVATE_EXT);
        user.setMFId(MFG_STANDARD);
        user.setGroup(false);
        user.setPriority(4U);
        user.setExplicitId(true);
        user.setSrcId(1001U);
        user.setDstId(1001U);

        // LCO 10: target 1001 (00 03 E9), Source ID 1001 (00 03 E9): 4A 01 04 00 03 E9 00 03 E9
        const std::vector<uint8_t> userWord = { 0x4AU, 0x01U, 0x04U, 0x00U, 0x03U, 0xE9U, 0x00U, 0x03U, 0xE9U,
            0x04U, 0x0AU, 0xD8U, 0xD5U, 0xBDU, 0x0DU, 0x0AU, 0x43U, 0x12U };

        const std::vector<std::vector<uint8_t>> words = repeat(harness, user, ext, 12U);
        REQUIRE(words.size() == 12U);
        for (size_t i = 0U; i < words.size(); i++) {
            INFO("LDU1 " << (i + 1U));
            CHECK(words[i] == (((i & 1U) == 0U) ? userWord : EXT_BB800_002_1001));
        }
    }
}

TEST_CASE("P25 RF voice of a roaming talker keeps its WUID as the call's source and names it by its home identity on the network",
    "[p25][host][roaming][air][conformance][voice][explicit-source][rf]")
{
    using namespace p25::defines;

    const AirSiteDataGuard siteDataGuard;

    // one LDU1 of a received sequence: its link control and whether a corrected frame carries it
    struct RFLDU1 {
        p25::lc::LC* lc;
        bool corrupt;
    };

    // feeds one superframe per LDU1 and returns the link control words aired
    auto play = [](AirP25Harness& harness, const std::vector<RFLDU1>& sequence) {
        uint8_t ldu1[P25_LDU_FRAME_LENGTH_BYTES + 2U];
        uint8_t ldu2[P25_LDU_FRAME_LENGTH_BYTES + 2U];
        buildRFLDU2(harness, ldu2);
        std::vector<std::vector<uint8_t>> words;
        for (const RFLDU1& item : sequence) {
            buildRFLDU1(harness, *item.lc, ldu1);
            if (item.corrupt) {
                REQUIRE(corruptLDU1LC(ldu1));
            }

            harness.m_control->processFrame(ldu1, sizeof(ldu1));
            harness.m_control->processFrame(ldu2, sizeof(ldu2));

            const std::vector<std::vector<uint8_t>> aired = drainLDU1Words(*harness.m_control);
            words.insert(words.end(), aired.begin(), aired.end());
        }

        return words;
    };

    // a control channel carrying voice, the roamer BB800.002.1001 served as WUID $E00000
    auto setup = [](AirP25Harness& harness) {
        HostTestHooks::p25SetVoiceOnControl(*harness.m_control, true);
        harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
        REQUIRE(harness.m_chLookup.initializeRFCh(1U));
        REQUIRE(harness.serveRoamer(0xBB800U, 0x002U, 1001U) == POOL_START);
        HostTestHooks::p25RegisterUnit(*harness.m_control, POOL_START);
        harness.m_control->affiliations()->groupAff(POOL_START, TALKGROUP);
    };

    auto extension = [](uint32_t sysId, uint32_t unitId) {
        p25::lc::LC ext;
        ext.setLCO(LCO::EXPLICIT_SOURCE_ID);
        ext.setMFId(MFG_STANDARD);
        ext.setNetId(0xBB800U);
        ext.setSysId(sysId);
        ext.setSrcId(unitId);
        return ext;
    };

    auto groupUser = []() {
        p25::lc::LC user;
        user.setLCO(LCO::GROUP);
        user.setMFId(MFG_STANDARD);
        user.setGroup(true);
        user.setPriority(4U);
        user.setExplicitId(true);
        user.setSrcId(POOL_START);
        user.setDstId(TALKGROUP);
        return user;
    };

    // the network names the roamer by its home identity, flagged, in every LDU1 of the call
    auto checkNetwork = [](const AirP25Harness& harness, size_t count, bool unitToUnit, uint32_t dstId) {
        const std::vector<AirNetwork::LDU1Write>& writes = harness.m_network.ldu1Writes();
        REQUIRE(writes.size() == count);
        for (size_t i = 0U; i < writes.size(); i++) {
            INFO("network LDU1 " << (i + 1U));
            CHECK(writes[i].lc.getSrcId() == 1001U);
            CHECK(writes[i].lc.getNetId() == 0xBB800U);
            CHECK(writes[i].lc.getSysId() == 0x002U);
            CHECK(writes[i].lc.getDstId() == dstId);
            const uint8_t expected = network::NET_CTRL_SRC_SUID | (unitToUnit ? network::NET_CTRL_U2U : 0U);
            CHECK(writes[i].controlByte == expected);
        }
    };

    SECTION("Group_Voice") {
        // LCO 0 (S = 1, source WUID) then LCO 9 alternate; the aired and network source never becomes the home Unit ID
        AirP25Harness harness(true);
        setup(harness);
        p25::lc::LC user = groupUser();
        p25::lc::LC ext = extension(0x002U, 1001U);

        const std::vector<std::vector<uint8_t>> words = play(harness,
            { { &user, false }, { &ext, false }, { &user, false }, { &ext, false }, { &user, false }, { &ext, false } });
        REQUIRE(words.size() == 6U);
        for (size_t i = 0U; i < words.size(); i++) {
            INFO("LDU1 " << (i + 1U));
            CHECK(words[i] == (((i & 1U) == 0U) ? GROUP_USER_S_WUID : EXT_BB800_002_1001));
        }

        checkNetwork(harness, 6U, false, TALKGROUP);
    }

    SECTION("Group_Voice_With_Corrected_Frames") {
        // the voice-user LC needing RS correction after the extension was received is not taken for a source change
        AirP25Harness harness(true);
        setup(harness);
        p25::lc::LC user = groupUser();
        p25::lc::LC ext = extension(0x002U, 1001U);

        const std::vector<std::vector<uint8_t>> words = play(harness,
            { { &user, false }, { &ext, false }, { &user, true }, { &ext, true }, { &user, true }, { &ext, false } });
        REQUIRE(words.size() == 6U);
        for (size_t i = 0U; i < words.size(); i++) {
            INFO("LDU1 " << (i + 1U));
            CHECK(words[i] == (((i & 1U) == 0U) ? GROUP_USER_S_WUID : EXT_BB800_002_1001));
        }

        checkNetwork(harness, 6U, false, TALKGROUP);
    }

    SECTION("Extension_Naming_Another_Roamer_Is_Not_Taken_For_The_Talker") {
        // a second roamer BB800.002.1002 holds $E00001; an extension naming it inside the call of the first does not
        //  change the call's source: the identity held for the WUID is aired and named on the network
        AirP25Harness harness(true);
        setup(harness);
        REQUIRE(harness.serveRoamer(0xBB800U, 0x002U, 1002U) == POOL_START + 1U);
        p25::lc::LC user = groupUser();
        p25::lc::LC other = extension(0x002U, 1002U);

        const std::vector<std::vector<uint8_t>> words = play(harness,
            { { &user, false }, { &other, false }, { &user, false }, { &other, true }, { &user, true } });
        REQUIRE(words.size() == 5U);
        CHECK(words[0U] == GROUP_USER_S_WUID);
        CHECK(words[1U] == EXT_BB800_002_1001);
        CHECK(words[2U] == GROUP_USER_S_WUID);
        CHECK(words[3U] == EXT_BB800_002_1001);
        CHECK(words[4U] == GROUP_USER_S_WUID);

        checkNetwork(harness, 5U, false, TALKGROUP);
    }

    SECTION("Third_System_Talker_On_A_Group_Homed_Elsewhere") {
        // the roamer of $002 talks on talkgroup 4001, which serves group $BB800.$004.$01F4, at a host without control
        //  whose FNE carries the talker SUID field: the extension is repeated with the held identity, and every network
        //  LDU1 names the group by its home with source 0 and the roamer in the field
        AirP25Harness harness(false);
        yaml::Node root;
        REQUIRE(yaml::Parse(root, std::string("roamingGroupMap:\n  - BB800.004.01F4=4001\n")));
        REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], true));
        harness.m_control->permittedTG(TALKGROUP);
        harness.m_network.carryTalkerSuid();
        REQUIRE(harness.serveRoamer(0xBB800U, 0x002U, 1001U) == POOL_START);
        p25::lc::LC user = groupUser();
        p25::lc::LC ext = extension(0x002U, 1001U);

        const std::vector<std::vector<uint8_t>> words = play(harness,
            { { &user, false }, { &ext, false }, { &user, true }, { &ext, false } });
        REQUIRE(words.size() == 4U);
        for (size_t i = 0U; i < words.size(); i++) {
            INFO("LDU1 " << (i + 1U));
            CHECK(words[i] == (((i & 1U) == 0U) ? GROUP_USER_S_WUID : EXT_BB800_002_1001));
        }

        const std::vector<AirNetwork::LDU1Write>& writes = harness.m_network.ldu1Writes();
        REQUIRE(writes.size() == 4U);
        for (size_t i = 0U; i < writes.size(); i++) {
            INFO("network LDU1 " << (i + 1U));
            CHECK(writes[i].lc.getSrcId() == 0U);
            CHECK(writes[i].lc.getDstId() == 0x01F4U);
            CHECK(writes[i].lc.getNetId() == 0xBB800U);
            CHECK(writes[i].lc.getSysId() == 0x004U);
            CHECK(writes[i].controlByte == network::NET_CTRL_DST_SUID);
            CHECK(writes[i].talker == network::roaming::SUID{ 0xBB800U, 0x002U, 1001U });
        }
    }

    SECTION("Own_Unit_Is_Unchanged") {
        // an own unit's voice is aired as received and named on the network unflagged
        AirP25Harness harness(true);
        setup(harness);
        HostTestHooks::p25RegisterUnit(*harness.m_control, 2001U);
        harness.m_control->affiliations()->groupAff(2001U, TALKGROUP);
        p25::lc::LC user = groupUser();
        user.setExplicitId(false);
        user.setSrcId(2001U);

        const std::vector<std::vector<uint8_t>> words = play(harness, { { &user, false }, { &user, true }, { &user, false } });
        REQUIRE(words.size() == 3U);
        for (const std::vector<uint8_t>& word : words) {
            CHECK(word == GROUP_USER_HOME_2001);
        }

        const std::vector<AirNetwork::LDU1Write>& writes = harness.m_network.ldu1Writes();
        REQUIRE(writes.size() == 3U);
        for (const AirNetwork::LDU1Write& write : writes) {
            CHECK(write.lc.getSrcId() == 2001U);
            CHECK(write.controlByte == 0U);
        }
    }

    SECTION("Unit_To_Unit_Voice") {
        // LCO 10 (Source ID the roamer's WUID, S = 1) then LCO 9 alternate (AABD-B 7.3.7)
        AirP25Harness harness(true);
        setup(harness);
        HostTestHooks::p25RegisterUnit(*harness.m_control, 1002U);
        p25::lc::LC ext = extension(0x002U, 1001U);
        p25::lc::LC user;
        user.setLCO(LCO::PRIVATE_EXT);
        user.setMFId(MFG_STANDARD);
        user.setGroup(false);
        user.setPriority(4U);
        user.setExplicitId(true);
        user.setSrcId(POOL_START);
        user.setDstId(1002U);

        // LCO 10: target 1002 (00 03 EA), Source ID $E00000: 4A 01 04 00 03 EA E0 00 00
        const std::vector<uint8_t> userOctets = { 0x4AU, 0x01U, 0x04U, 0x00U, 0x03U, 0xEAU, 0xE0U, 0x00U, 0x00U };

        const std::vector<std::vector<uint8_t>> words = play(harness,
            { { &user, false }, { &ext, false }, { &user, true }, { &ext, true }, { &user, false }, { &ext, false } });
        REQUIRE(words.size() == 6U);
        for (size_t i = 0U; i < words.size(); i++) {
            INFO("LDU1 " << (i + 1U));
            const std::vector<uint8_t> expected = ((i & 1U) == 0U) ? userOctets :
                std::vector<uint8_t>(EXT_BB800_002_1001.begin(), EXT_BB800_002_1001.begin() + 9);
            CHECK(std::vector<uint8_t>(words[i].begin(), words[i].begin() + 9) == expected);
        }

        checkNetwork(harness, 6U, true, 1002U);
    }
}

TEST_CASE("P25 roaming SU's packet data requests are answered as the data standards require and go nowhere else",
    "[p25][host][roaming][air][conformance][data]")
{
    using namespace p25::defines;

    const AirSiteDataGuard siteDataGuard;
    AirP25Harness harness(true);
    HostTestHooks::p25SetSNDCPSupport(*harness.m_control, true);
    harness.drainFrames();

    // an SN-Context Activation Request (TIA-102.BAEB-C 6.3.1 layout as the decoder reads it): PDU type 0 with the SNDCP
    //  version in octet 0, NSAPI 1 and the dynamic address type in octet 1, no address, no options
    uint8_t request[P25_PDU_CONFIRMED_LENGTH_BYTES];
    ::memset(request, 0x00U, sizeof(request));
    request[0U] = 0x01U;
    request[1U] = 0x10U | SNDCPNAT::IPV4_DYN_ADDR;

    // header CRC of every expected header block
    auto headerCrcOk = [](const std::vector<uint8_t>& header) {
        return header.size() == P25_PDU_UNCONFIRMED_LENGTH_BYTES && edac::CRC::checkCCITT162(header.data(), header.size());
    };

    SECTION("Roamer_Context_Activation_Is_Acknowledged_And_Rejected") {
        p25::data::DataHeader header;
        header.setFormat(PDUFormatType::CONFIRMED);
        header.setSAP(PDUSAP::SNDCP_CTRL_DATA);
        header.setLLId(POOL_START);
        header.setNs(3U);

        CHECK_FALSE(HostTestHooks::p25ProcessSNDCPControl(*harness.m_control, header, request, sizeof(request)));
        CHECK_FALSE(HostTestHooks::p25IsSNDCPInitialized(*harness.m_control, POOL_START));

        const std::vector<AirPDU> pdus = drainDataPDUs(*harness.m_control);
        REQUIRE(pdus.size() == 2U);

        // the request's own acknowledgement (BAAA-B 5.5, Figure 21): I/O 1, format %00011; class %00 type %001 status
        //  N(R) = 3; MFID 0; LLID $E00000; X = 1, no blocks; Source LLID null
        const std::vector<uint8_t> ack = { 0x23U, 0x0BU, 0x00U, 0xE0U, 0x00U, 0x00U, 0x80U, 0x00U, 0x00U, 0x00U };
        CHECK(std::vector<uint8_t>(pdus[0U].header.begin(), pdus[0U].header.begin() + 10) == ack);
        CHECK(headerCrcOk(pdus[0U].header));
        CHECK(pdus[0U].blocks.empty());

        // the SN-Context Activation Reject (BAEB-C Figure 22, Table 10, Table 27): octet 0 PDU type 3 and NSAPI 1,
        //  octet 1 reject code 1 (SU Not Provisioned for PDS), as a confirmed data packet (BAAA-B Figure 18) of one
        //  block to the SU's WUID: A/N 1, I/O 1, format %10110; SAP $06; MFID 0; LLID; F 1, one block to follow; pad
        //  of 16 - 4 - 2 = 10 octets; S 0, N(S) 0, FSNF %1000 (a single fragment); header offset 0
        const std::vector<uint8_t> reject = { 0x76U, 0xC6U, 0x00U, 0xE0U, 0x00U, 0x00U, 0x81U, 0x0AU, 0x08U, 0x00U };
        CHECK(std::vector<uint8_t>(pdus[1U].header.begin(), pdus[1U].header.begin() + 10) == reject);
        CHECK(headerCrcOk(pdus[1U].header));
        REQUIRE(pdus[1U].blocks.size() == 1U);
        const std::vector<uint8_t>& block = pdus[1U].blocks[0U];
        CHECK((block[0U] >> 1) == 0U);                  // data block serial number 0
        CHECK(block[2U] == 0x31U);
        CHECK(block[3U] == 0x01U);
        for (size_t i = 4U; i < 14U; i++) {
            CHECK(block[i] == 0x00U);                   // pad octets
        }

        // nothing about the request goes to the network
        CHECK(harness.m_network.pduWrites() == 0U);
    }

    SECTION("Roamer_Unacknowledged_Request_Is_Rejected_Without_An_Acknowledgement") {
        p25::data::DataHeader header;
        header.setFormat(PDUFormatType::UNCONFIRMED);
        header.setSAP(PDUSAP::SNDCP_CTRL_DATA);
        header.setLLId(POOL_START);

        CHECK_FALSE(HostTestHooks::p25ProcessSNDCPControl(*harness.m_control, header, request, sizeof(request)));
        const std::vector<AirPDU> pdus = drainDataPDUs(*harness.m_control);
        REQUIRE(pdus.size() == 1U);
        CHECK(pdus[0U].header[0U] == 0x76U);
        REQUIRE(pdus[0U].blocks.size() == 1U);
        CHECK(pdus[0U].blocks[0U][2U] == 0x31U);
        CHECK(pdus[0U].blocks[0U][3U] == 0x01U);
    }

    SECTION("Roamer_Context_Deactivation_Gets_No_SNDCP_Response") {
        // a deactivation request has no SNDCP layer response (BAEB-C 5.2.6.2): PDU type 2, NSAPI 1, deactivate all
        uint8_t deactivation[P25_PDU_CONFIRMED_LENGTH_BYTES];
        ::memset(deactivation, 0x00U, sizeof(deactivation));
        deactivation[0U] = 0x21U;
        deactivation[1U] = 0x00U;

        p25::data::DataHeader header;
        header.setFormat(PDUFormatType::CONFIRMED);
        header.setSAP(PDUSAP::SNDCP_CTRL_DATA);
        header.setLLId(POOL_START);

        CHECK_FALSE(HostTestHooks::p25ProcessSNDCPControl(*harness.m_control, header, deactivation, sizeof(deactivation)));
        CHECK(drainDataPDUs(*harness.m_control).empty());
        CHECK(harness.m_network.pduWrites() == 0U);
    }

    SECTION("Own_Unit_Context_Activation_Is_Left_To_The_FNE") {
        p25::data::DataHeader header;
        header.setFormat(PDUFormatType::CONFIRMED);
        header.setSAP(PDUSAP::SNDCP_CTRL_DATA);
        header.setLLId(1001U);

        CHECK(HostTestHooks::p25ProcessSNDCPControl(*harness.m_control, header, request, sizeof(request)));
        CHECK(HostTestHooks::p25IsSNDCPInitialized(*harness.m_control, 1001U));
        CHECK(drainDataPDUs(*harness.m_control).empty());
    }

    SECTION("Roamer_Conventional_Registration_Is_Denied") {
        // Packet Data Registration Request - Connect (BAEJ-A 4.2.1): RT %0000, RO 0, LLID $E00000
        uint8_t connect[p25::data::ConventionalRegistration::LENGTH];
        ::memset(connect, 0x00U, sizeof(connect));
        SET_UINT24(POOL_START, connect, 1U);

        p25::data::DataHeader header;
        header.setFormat(PDUFormatType::CONFIRMED);
        header.setSAP(PDUSAP::CONV_DATA_REG);
        header.setLLId(POOL_START);

        CHECK_FALSE(HostTestHooks::p25ProcessConvDataReg(*harness.m_control, header, false, connect, sizeof(connect)));
        const std::vector<AirPDU> pdus = drainDataPDUs(*harness.m_control);
        REQUIRE(pdus.size() == 1U);

        // Packet Data Registration Response - Denied (BAEJ-A 4.2.3, Table 3 RT %0101, Figure 6): RT and RO $50, LLID,
        //  reserved and IP address zero; a confirmed packet to the SU's WUID, SAP $20, one block holding 12 + 4 octets
        const std::vector<uint8_t> denied = { 0x76U, 0xE0U, 0x00U, 0xE0U, 0x00U, 0x00U, 0x81U, 0x00U, 0x08U, 0x00U };
        CHECK(std::vector<uint8_t>(pdus[0U].header.begin(), pdus[0U].header.begin() + 10) == denied);
        CHECK(headerCrcOk(pdus[0U].header));
        REQUIRE(pdus[0U].blocks.size() == 1U);
        const std::vector<uint8_t> payload = { 0x50U, 0xE0U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U };
        CHECK(std::vector<uint8_t>(pdus[0U].blocks[0U].begin() + 2, pdus[0U].blocks[0U].begin() + 14) == payload);
        CHECK(harness.m_network.pduWrites() == 0U);

        // a disconnect is unconfirmed and gets no response
        uint8_t disconnect[p25::data::ConventionalRegistration::DISCONNECT_LENGTH];
        ::memset(disconnect, 0x00U, sizeof(disconnect));
        disconnect[0U] = static_cast<uint8_t>(PDURegType::DISCONNECT << 4U);
        SET_UINT24(POOL_START, disconnect, 1U);
        header.setFormat(PDUFormatType::UNCONFIRMED);
        CHECK_FALSE(HostTestHooks::p25ProcessConvDataReg(*harness.m_control, header, false, disconnect, sizeof(disconnect)));
        CHECK(drainDataPDUs(*harness.m_control).empty());
    }

    SECTION("Own_Unit_Conventional_Registration_Is_Left_To_The_FNE") {
        uint8_t connect[p25::data::ConventionalRegistration::LENGTH];
        ::memset(connect, 0x00U, sizeof(connect));
        SET_UINT24(1001U, connect, 1U);

        p25::data::DataHeader header;
        header.setFormat(PDUFormatType::CONFIRMED);
        header.setSAP(PDUSAP::CONV_DATA_REG);
        header.setLLId(1001U);

        CHECK(HostTestHooks::p25ProcessConvDataReg(*harness.m_control, header, false, connect, sizeof(connect)));
        CHECK(drainDataPDUs(*harness.m_control).empty());
    }
}


TEST_CASE("P25 roaming SU's answer to a group affiliation query is compared with the affiliation held for its WUID",
    "[p25][host][roaming][air][conformance][group][affq]")
{
    using namespace p25::defines;

    const AirSiteDataGuard siteDataGuard;
    AirP25Harness harness(true);

    uint8_t raw[P25_TSBK_LENGTH_BYTES];

    SECTION("Roamer_Answer_Matching_The_Held_Affiliation_Is_Acknowledged") {
        // roamer $BB800.$002.2002 holds WUID $E00000 and is affiliated to talkgroup 4001 here
        const uint32_t wuid = harness.serveRoamer(0xBB800U, 0x002U, 2002U);
        HostTestHooks::p25RegisterUnit(*harness.m_control, wuid);
        harness.m_control->affiliations()->groupAff(wuid, TALKGROUP);
        harness.m_control->control()->writeRF_TSDU_Grp_Aff_Q(wuid);
        drainTSBKs(*harness.m_control);

        buildGroupAffQueryResponse(wuid, SITE_ANNC_GROUP, TALKGROUP, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, TSBKO::OSP_DENY_RSP) == nullptr);
        CHECK(findTSBK(tsbks, TSBKO::OSP_U_REG_CMD) == nullptr);

        /*
        ** ACK_RSP_FNE (AABC-E 6.2.1.1) naming the roamer as the only SU, by its home identity: octet 0 = LB, opcode
        **  %100000 = $A0; octet 1 MFID $00; octet 2 = AIV 1, EX 1, service type %101001 = $E9; octets 3-6 WACN ID
        **  $BB800 and System ID $002 = BB 80 00 02; octets 7-9 Target ID 2002 = 00 07 D2; CRC F9 4D (before the fix the
        **  answer was dropped and nothing was aired)
        */
        const std::vector<uint8_t> ack = { 0xA0U, 0x00U, 0xE9U, 0xBBU, 0x80U, 0x00U, 0x02U, 0x00U, 0x07U, 0xD2U, 0xF9U, 0x4DU };
        const std::vector<uint8_t>* aired = findTSBK(tsbks, TSBKO::IOSP_ACK_RSP);
        REQUIRE(aired != nullptr);
        CHECK(*aired == ack);
        CHECK(HostTestHooks::p25IsGroupAff(*harness.m_control, wuid, TALKGROUP));
    }

    SECTION("Roamer_Answer_Not_Matching_The_Held_Affiliation_Draws_Deny_And_Registration_Command") {
        // the site dropped the roamer's affiliation (as when a group home is lost) but the roamer still names 4001
        const uint32_t wuid = harness.serveRoamer(0xBB800U, 0x002U, 2002U);
        HostTestHooks::p25RegisterUnit(*harness.m_control, wuid);
        harness.m_control->control()->writeRF_TSDU_Grp_Aff_Q(wuid);
        drainTSBKs(*harness.m_control);

        buildGroupAffQueryResponse(wuid, SITE_ANNC_GROUP, TALKGROUP, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_ACK_RSP) == nullptr);

        /*
        ** DENY_RSP (AABC-E 6.2.5): octet 0 = LB, opcode %100111 = $A7; octet 1 MFID $00; octet 2 = AIV 0, service type
        **  $29; octet 3 reason $30 (target group not valid); octets 4-6 zero (not an audience service); octets 7-9
        **  Target Address $E00000; CRC E5 E1
        */
        const std::vector<uint8_t> deny = { 0xA7U, 0x00U, 0x29U, 0x30U, 0x00U, 0x00U, 0x00U, 0xE0U, 0x00U, 0x00U, 0xE5U, 0xE1U };
        const std::vector<uint8_t>* airedDeny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
        REQUIRE(airedDeny != nullptr);
        CHECK(*airedDeny == deny);
        const std::vector<uint8_t>* cmd = findTSBK(tsbks, TSBKO::OSP_U_REG_CMD);
        REQUIRE(cmd != nullptr);
        const uint32_t cmdTarget = GET_UINT24(cmd->data(), 4U);
        CHECK(cmdTarget == wuid);
    }

    SECTION("Answer_From_An_Unassigned_WUID_Draws_A_Registration_Command") {
        // a pool WUID with no roaming SU behind it must register again (TIA-102.AABD-B 6.6.1)
        const uint32_t wuid = POOL_START + 0x10U;
        buildGroupAffQueryResponse(wuid, SITE_ANNC_GROUP, TALKGROUP, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_ACK_RSP) == nullptr);
        CHECK(findTSBK(tsbks, TSBKO::OSP_DENY_RSP) == nullptr);
        const std::vector<uint8_t>* cmd = findTSBK(tsbks, TSBKO::OSP_U_REG_CMD);
        REQUIRE(cmd != nullptr);
        const uint32_t cmdTarget = GET_UINT24(cmd->data(), 4U);
        CHECK(cmdTarget == wuid);
    }

    SECTION("Home_Unit_Answer_Unchanged") {
        // own unit 1001 affiliated to 4001: ACK_RSP_FNE AIV 1, EX 0, service $29 = $A9; octets 3-6 the system address
        //  $FFFFFD as the source (00 FF FF FD); octets 7-9 target 1001 = 00 03 E9; CRC 6C A9, as before
        HostTestHooks::p25RegisterUnit(*harness.m_control, 1001U);
        harness.m_control->affiliations()->groupAff(1001U, TALKGROUP);
        harness.m_control->control()->writeRF_TSDU_Grp_Aff_Q(1001U);
        drainTSBKs(*harness.m_control);

        buildGroupAffQueryResponse(1001U, SITE_ANNC_GROUP, TALKGROUP, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, TSBKO::OSP_DENY_RSP) == nullptr);
        const std::vector<uint8_t> ack = { 0xA0U, 0x00U, 0xA9U, 0x00U, 0xFFU, 0xFFU, 0xFDU, 0x00U, 0x03U, 0xE9U, 0x6CU, 0xA9U };
        const std::vector<uint8_t>* aired = findTSBK(tsbks, TSBKO::IOSP_ACK_RSP);
        REQUIRE(aired != nullptr);
        CHECK(*aired == ack);
    }
}

/*
** Extended format OSPs of the supplementary services (AABC-E 6.2.1.2, 6.2.4.2, 6.2.10.2, 6.2.17.2, 6.2.18.2), written
**  out by hand. Header block: octet 0 = %0 AN=0 IO=1 %10111 = $37; octet 1 = %11 SAP 61 = $FD; octet 2 MFID $00;
**  octets 3-5 Target Address; octet 6 = %1 blocks to follow 2 = $82; octet 7 opcode; octets 8-9 Source WACN ID
**  b19-b4; octets 10-11 header CRC. First data block: octet 0 Source WACN ID b3-b0 and System ID b11-b8; octet 1
**  System ID b7-b0; octets 2-4 Source ID; octets 5-9 message specific (ACK_RSP_FNE: octet 9 b5-b0 Service Type;
**  MSG_UPDT octets 5-6 Message; STS_UPDT octets 5-6 Status; otherwise reserved); octets 10-11 Source Address
**  b23-b8. Last data block: octet 0 Source Address b7-b0; octets 1-2 Target WACN ID b19-b4; octet 3 WACN ID b3-b0
**  and System ID b11-b8; octet 4 System ID b7-b0; octets 5-7 Target ID; octets 8-11 packet CRC over the 20 data
**  octets. The CRCs were computed independently of the encoder (CRC-CCITT and CRC-32 of AAAA-B).
*/
TEST_CASE("P25 extended supplementary service OSPs name both parties by their full identities as TIA-102.AABC-E lays them out",
    "[p25][host][roaming][air][conformance][sd]")
{
    using namespace p25::defines;
    using namespace p25::lc::tsbk;

    const AirSiteDataGuard siteDataGuard;
    AirP25Harness harness(true);
    harness.drainFrames();

    SECTION("Acknowledge_Response_FNE") {
        // own unit 1001 ($0003E9) accepted the call alert of roamer $BB800.$002.2002 ($0007D2), WUID $E00000
        MBT_IOSP_ACK_RSP osp;
        osp.setService(TSBKO::IOSP_CALL_ALRT);
        osp.setSrcId(1001U);
        osp.setSrcIdentity(0xBB800U, 0x001U, 1001U);
        osp.setDstId(POOL_START);
        osp.setDstIdentity(0xBB800U, 0x002U, 2002U);
        HostTestHooks::p25WriteAMBT(*harness.m_control, &osp);

        const std::vector<uint8_t> expected = {
            0x37U, 0xFDU, 0x00U, 0xE0U, 0x00U, 0x00U, 0x82U, 0x20U, 0xBBU, 0x80U, 0xF9U, 0xCEU,
            0x00U, 0x01U, 0x00U, 0x03U, 0xE9U, 0x00U, 0x00U, 0x00U, 0x00U, 0x1FU, 0x00U, 0x03U,
            0xE9U, 0xBBU, 0x80U, 0x00U, 0x02U, 0x00U, 0x07U, 0xD2U, 0x33U, 0x18U, 0x95U, 0x72U };
        CHECK(drainAMBT(*harness.m_control, TSBKO::IOSP_ACK_RSP) == expected);
    }

    SECTION("Call_Alert") {
        // roamer $BB800.$002.2002 (WUID $E00000) alerts own unit 1001
        MBT_IOSP_CALL_ALRT osp;
        osp.setSrcId(POOL_START);
        osp.setSrcIdentity(0xBB800U, 0x002U, 2002U);
        osp.setDstId(1001U);
        osp.setDstIdentity(0xBB800U, 0x001U, 1001U);
        HostTestHooks::p25WriteAMBT(*harness.m_control, &osp);

        const std::vector<uint8_t> expected = {
            0x37U, 0xFDU, 0x00U, 0x00U, 0x03U, 0xE9U, 0x82U, 0x1FU, 0xBBU, 0x80U, 0x55U, 0x29U,
            0x00U, 0x02U, 0x00U, 0x07U, 0xD2U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0xE0U, 0x00U,
            0x00U, 0xBBU, 0x80U, 0x00U, 0x01U, 0x00U, 0x03U, 0xE9U, 0xBDU, 0xF9U, 0xE6U, 0x25U };
        CHECK(drainAMBT(*harness.m_control, TSBKO::IOSP_CALL_ALRT) == expected);
    }

    SECTION("Message_Update") {
        // own unit 1001 sends message $1234 to the roamer
        MBT_IOSP_MSG_UPDT osp;
        osp.setMessage(0x1234U);
        osp.setSrcId(1001U);
        osp.setSrcIdentity(0xBB800U, 0x001U, 1001U);
        osp.setDstId(POOL_START);
        osp.setDstIdentity(0xBB800U, 0x002U, 2002U);
        HostTestHooks::p25WriteAMBT(*harness.m_control, &osp);

        const std::vector<uint8_t> expected = {
            0x37U, 0xFDU, 0x00U, 0xE0U, 0x00U, 0x00U, 0x82U, 0x1CU, 0xBBU, 0x80U, 0x49U, 0x0AU,
            0x00U, 0x01U, 0x00U, 0x03U, 0xE9U, 0x12U, 0x34U, 0x00U, 0x00U, 0x00U, 0x00U, 0x03U,
            0xE9U, 0xBBU, 0x80U, 0x00U, 0x02U, 0x00U, 0x07U, 0xD2U, 0x57U, 0x03U, 0x52U, 0xF9U };
        CHECK(drainAMBT(*harness.m_control, TSBKO::IOSP_MSG_UPDT) == expected);
    }

    SECTION("Status_Update_From_A_Unit_With_No_Address_Here") {
        // unit $BB801.$123.$0ABCDE, with no address here (Source Address "No unit", $000000), sends status $A55A to
        //  own unit 1001; the WACN ID b3-b0 ($1) and System ID b11-b8 ($1) share octet 0 of the first data block
        MBT_IOSP_STS_UPDT osp;
        osp.setStatus(0xA55AU);
        osp.setSrcId(0U);
        osp.setSrcIdentity(0xBB801U, 0x123U, 0x0ABCDEU);
        osp.setDstId(1001U);
        osp.setDstIdentity(0xBB800U, 0x001U, 1001U);
        HostTestHooks::p25WriteAMBT(*harness.m_control, &osp);

        const std::vector<uint8_t> expected = {
            0x37U, 0xFDU, 0x00U, 0x00U, 0x03U, 0xE9U, 0x82U, 0x18U, 0xBBU, 0x80U, 0xD0U, 0xB9U,
            0x11U, 0x23U, 0x0AU, 0xBCU, 0xDEU, 0xA5U, 0x5AU, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
            0x00U, 0xBBU, 0x80U, 0x00U, 0x01U, 0x00U, 0x03U, 0xE9U, 0x15U, 0xDAU, 0x40U, 0x22U };
        CHECK(drainAMBT(*harness.m_control, TSBKO::IOSP_STS_UPDT) == expected);
    }

    SECTION("Status_Query") {
        // own unit 1001 queries the roamer's status
        MBT_OSP_STS_Q osp;
        osp.setSrcId(1001U);
        osp.setSrcIdentity(0xBB800U, 0x001U, 1001U);
        osp.setDstId(POOL_START);
        osp.setDstIdentity(0xBB800U, 0x002U, 2002U);
        HostTestHooks::p25WriteAMBT(*harness.m_control, &osp);

        const std::vector<uint8_t> expected = {
            0x37U, 0xFDU, 0x00U, 0xE0U, 0x00U, 0x00U, 0x82U, 0x1AU, 0xBBU, 0x80U, 0xFBU, 0xAAU,
            0x00U, 0x01U, 0x00U, 0x03U, 0xE9U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x03U,
            0xE9U, 0xBBU, 0x80U, 0x00U, 0x02U, 0x00U, 0x07U, 0xD2U, 0xA7U, 0x79U, 0x95U, 0xBEU };
        CHECK(drainAMBT(*harness.m_control, TSBKO::OSP_STS_Q) == expected);
    }

    /*
    ** EXT_FNCT_CMD extended (AABC-E 6.2.6.2): header octet 6 = %1 blocks to follow 1 = $81; octet 7 opcode $24;
    **  octets 8-9 Source WACN ID b19-b4. Data block: octet 0 WACN ID b3-b0 and System ID b11-b8; octet 1 System ID
    **  b7-b0; octets 2-6 Extended Function (class $00, operand $7F inhibit, argument the FNE reserved address
    **  $FFFFFC); octet 7 reserved; octets 8-11 packet CRC over the 8 data octets.
    */
    SECTION("Extended_Function_Command") {
        MBT_IOSP_EXT_FNCT osp;
        osp.setExtendedFunction(ExtendedFunctions::INHIBIT);
        osp.setSrcId(WUID_FNE);
        osp.setSrcSystem(0xBB800U, 0x001U);
        osp.setDstId(POOL_START);
        HostTestHooks::p25WriteAMBT(*harness.m_control, &osp);

        const std::vector<uint8_t> expected = {
            0x37U, 0xFDU, 0x00U, 0xE0U, 0x00U, 0x00U, 0x81U, 0x24U, 0xBBU, 0x80U, 0xBEU, 0xD2U,
            0x00U, 0x01U, 0x00U, 0x7FU, 0xFFU, 0xFFU, 0xFCU, 0x00U, 0x88U, 0xC7U, 0x75U, 0x1DU };
        CHECK(drainAMBT(*harness.m_control, TSBKO::IOSP_EXT_FNCT, 1U) == expected);
    }
}

TEST_CASE("P25 extended inbound status query response decodes the target identity as TIA-102.AABC-E lays it out",
    "[p25][roaming][air][conformance][sd]")
{
    using namespace p25::defines;

    // STS_Q_RSP extended (AABC-E 6.1.14.2): header LLID Source Address 1001; octets 8-9 the status $4321; data octets
    //  0-3 target WACN ID $BB801 and System ID $123, 4-6 Target ID $0ABCDE, 7 reserved
    p25::data::DataHeader header;
    header.setFormat(PDUFormatType::AMBT);
    header.setSAP(PDUSAP::TRUNK_CTRL);
    header.setMFId(MFG_STANDARD);
    header.setOutbound(false);
    header.setLLId(1001U);
    header.setBlocksToFollow(1U);
    header.setAMBTOpcode(TSBKO::ISP_STS_Q_RSP);
    header.setAMBTField8(0x43U);
    header.setAMBTField9(0x21U);

    uint8_t raw[P25_PDU_UNCONFIRMED_LENGTH_BYTES] = { 0xBBU, 0x80U, 0x11U, 0x23U, 0x0AU, 0xBCU, 0xDEU, 0x00U };
    p25::data::DataBlock blocks[1U];
    blocks[0U].setFormat(header);
    blocks[0U].setData(raw);

    std::unique_ptr<p25::lc::AMBT> ambt = p25::lc::tsbk::TSBKFactory::createAMBT(header, blocks);
    REQUIRE(ambt != nullptr);
    p25::lc::tsbk::MBT_ISP_STS_Q_RSP* rsp = dynamic_cast<p25::lc::tsbk::MBT_ISP_STS_Q_RSP*>(ambt.get());
    REQUIRE(rsp != nullptr);
    CHECK(rsp->getLCO() == TSBKO::ISP_STS_Q_RSP);
    CHECK(rsp->getSrcId() == 1001U);
    CHECK(rsp->getStatus() == 0x4321U);
    CHECK(rsp->getNetId() == 0xBB801U);
    CHECK(rsp->getSysId() == 0x123U);
    CHECK(rsp->getDstId() == 0x0ABCDEU);
}

TEST_CASE("P25 unit-to-unit answer request takes the extended format whenever a party is away from its home",
    "[p25][host][roaming][air][conformance][u2u]")
{
    using namespace p25::defines;

    const AirSiteDataGuard siteDataGuard;
    AirP25Harness harness(true);
    const uint32_t wuid = harness.serveRoamer(0xBB800U, 0x002U, 2002U);
    REQUIRE(wuid == POOL_START);
    HostTestHooks::p25RegisterUnit(*harness.m_control, 1001U);
    HostTestHooks::p25RegisterUnit(*harness.m_control, 1002U);
    HostTestHooks::p25RegisterUnit(*harness.m_control, wuid);
    harness.drainFrames();

    p25::UnitParty own;
    own.address = 1001U;
    own.suid = network::roaming::SUID{ 0xBB800U, 0x001U, 1001U };
    p25::UnitParty ownCaller;
    ownCaller.address = 1002U;
    ownCaller.suid = network::roaming::SUID{ 0xBB800U, 0x001U, 1002U };
    p25::UnitParty roamer;
    roamer.address = wuid;
    roamer.wuid = true;
    roamer.foreign = true;
    roamer.suid = network::roaming::SUID{ 0xBB800U, 0x002U, 2002U };

    SECTION("Two_Units_At_Their_Common_Home_Take_The_Abbreviated_Format") {
        HostTestHooks::p25WriteUUAnsReq(*harness.m_control, ownCaller, own, 0x04U);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* req = findTSBK(tsbks, TSBKO::IOSP_UU_ANS);
        REQUIRE(req != nullptr);
        // octets 4-6 Target Address, 7-9 Source Address
        CHECK((((uint32_t)(*req)[4U] << 16) | ((uint32_t)(*req)[5U] << 8) | (*req)[6U]) == 1001U);
        CHECK((((uint32_t)(*req)[7U] << 16) | ((uint32_t)(*req)[8U] << 8) | (*req)[9U]) == 1002U);
        CHECK(drainAMBT(*harness.m_control, TSBKO::IOSP_UU_ANS, 1U).empty());
    }

    /*
    ** UU_ANS_REQ extended (AABC-E 4.2.4.2), service options $04: header octet 6 = $81; octet 7 opcode $05; octets 3-5
    **  Target Address 1001; octet 8 service options; octet 9 reserved. Data block: octet 0 reserved; octets 1-4
    **  Source WACN ID $BB800 and System ID $002; octets 5-7 Source ID 2002 ($0007D2); octets 8-11 packet CRC.
    */
    SECTION("Roamer_Holding_A_WUID_Is_Named_By_Its_Full_Identity") {
        // before the fix a calling roamer with a WUID here was named by the abbreviated request's Source Address
        HostTestHooks::p25WriteUUAnsReq(*harness.m_control, roamer, own, 0x04U);
        const std::vector<uint8_t> expected = {
            0x37U, 0xFDU, 0x00U, 0x00U, 0x03U, 0xE9U, 0x81U, 0x05U, 0x04U, 0x00U, 0xD5U, 0xECU,
            0x00U, 0xBBU, 0x80U, 0x00U, 0x02U, 0x00U, 0x07U, 0xD2U, 0x68U, 0xBEU, 0xCBU, 0x5BU };
        CHECK(drainAMBT(*harness.m_control, TSBKO::IOSP_UU_ANS, 1U) == expected);
    }
}

/*
** ACK_RSP_FNE sourced by the FNE (AABC-E 6.2.1.1) names one SU only. Octet 0 = LB, opcode %100000 = $A0; octet 1 MFID $00;
**  octet 2 AIV, EX and the Service Type; octets 3-6 the Additional Information; octets 7-9 the Target Address (EX 0) or
**  Target ID (EX 1); octets 10-11 the CRC-CCITT, computed independently of the encoder. With EX 0 the Additional
**  Information is the system's address $FFFFFD as the source; with EX 1 it is the target's home WACN ID and System ID.
*/
TEST_CASE("P25 acknowledgement sourced by the FNE names a roaming SU alone by its home identity",
    "[p25][host][roaming][air][conformance][ack]")
{
    using namespace p25::defines;

    const AirSiteDataGuard siteDataGuard;
    AirP25Harness harness(true);
    const uint32_t wuid = harness.serveRoamer(0xBB800U, 0x002U, 2002U);
    REQUIRE(wuid == POOL_START);
    HostTestHooks::p25RegisterUnit(*harness.m_control, 1001U);
    HostTestHooks::p25RegisterUnit(*harness.m_control, wuid);
    harness.drainFrames();

    SECTION("Roamer_Named_By_Its_Home_WACN_ID_System_ID_And_Target_ID") {
        // AIV 1, EX 1, service CALL_ALRT %011111 = $DF; WACN ID $BB800, System ID $002; Target ID 2002 = 00 07 D2
        HostTestHooks::p25WriteAckFNE(*harness.m_control, wuid, TSBKO::IOSP_CALL_ALRT, false);
        const std::vector<uint8_t> expected = { 0xA0U, 0x00U, 0xDFU, 0xBBU, 0x80U, 0x00U, 0x02U, 0x00U, 0x07U, 0xD2U, 0x3FU, 0x5AU };
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* ack = findTSBK(tsbks, TSBKO::IOSP_ACK_RSP);
        REQUIRE(ack != nullptr);
        CHECK(*ack == expected);
    }

    SECTION("Roamer_Named_By_Its_Home_Identity_When_The_Caller_Asks_For_The_Extended_Form") {
        // the site's WACN ID and System ID would pair the WUID into another unit's SUID
        HostTestHooks::p25WriteAckFNE(*harness.m_control, wuid, TSBKO::IOSP_CALL_ALRT, true);
        const std::vector<uint8_t> expected = { 0xA0U, 0x00U, 0xDFU, 0xBBU, 0x80U, 0x00U, 0x02U, 0x00U, 0x07U, 0xD2U, 0x3FU, 0x5AU };
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* ack = findTSBK(tsbks, TSBKO::IOSP_ACK_RSP);
        REQUIRE(ack != nullptr);
        CHECK(*ack == expected);
    }

    SECTION("Home_Unit_Unchanged") {
        // AIV 1, EX 0, service $1F = $9F; source the system $FFFFFD (00 FF FF FD); target 1001 = 00 03 E9, as before
        HostTestHooks::p25WriteAckFNE(*harness.m_control, 1001U, TSBKO::IOSP_CALL_ALRT, false);
        const std::vector<uint8_t> expected = { 0xA0U, 0x00U, 0x9FU, 0x00U, 0xFFU, 0xFFU, 0xFDU, 0x00U, 0x03U, 0xE9U, 0xAAU, 0xBEU };
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* ack = findTSBK(tsbks, TSBKO::IOSP_ACK_RSP);
        REQUIRE(ack != nullptr);
        CHECK(*ack == expected);
    }

    SECTION("Pool_Address_With_No_Roamer_Unchanged") {
        // a lapsed pool WUID names no SU with a home identity: AIV 1, EX 0 to the address, as before
        HostTestHooks::p25WriteAckFNE(*harness.m_control, POOL_START + 0x10U, TSBKO::IOSP_CALL_ALRT, false);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* ack = findTSBK(tsbks, TSBKO::IOSP_ACK_RSP);
        REQUIRE(ack != nullptr);
        const uint32_t source = GET_UINT32(ack->data(), 3U);
        const uint32_t target = GET_UINT24(ack->data(), 7U);
        CHECK((*ack)[2U] == 0x9FU);
        CHECK(source == WUID_SYSTEM);
        CHECK(target == POOL_START + 0x10U);
    }

    // a unit's cancellation of its own unit-to-unit call is acknowledged by the FNE (ISP_CAN_SRV_REQ, AABC-E 6.1.2)
    auto cancelUnitCall = [&](uint32_t srcId) {
        uint8_t raw[P25_TSBK_LENGTH_BYTES];
        ::memset(raw, 0x00U, sizeof(raw));
        raw[0U] = 0x80U | TSBKO::ISP_CAN_SRV_REQ;                                  // LB, opcode
        raw[1U] = MFG_STANDARD;
        raw[2U] = TSBKO::IOSP_UU_VCH;                                              // AIV 0, Service Type
        raw[3U] = 0x10U;                                                           // Reason Code
        SET_UINT24(srcId, raw, 7U);                                                // Source Address
        edac::CRC::addCCITT162(raw, P25_TSBK_LENGTH_BYTES);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* ack = findTSBK(tsbks, TSBKO::IOSP_ACK_RSP);
        return (ack != nullptr) ? *ack : std::vector<uint8_t>();
    };

    SECTION("Roamer_Cancel_Of_Its_Unit_Call_Acknowledged_By_Its_Home_Identity") {
        // AIV 1, EX 1, service UU_VCH %000100 = $C4; WACN ID $BB800, System ID $002; Target ID 2002 (before the fix the
        //  WUID was the Target Address with the system's address as the source)
        const std::vector<uint8_t> expected = { 0xA0U, 0x00U, 0xC4U, 0xBBU, 0x80U, 0x00U, 0x02U, 0x00U, 0x07U, 0xD2U, 0xD4U, 0x41U };
        CHECK(cancelUnitCall(wuid) == expected);
    }

    SECTION("Home_Unit_Cancel_Of_Its_Unit_Call_Unchanged") {
        const std::vector<uint8_t> expected = { 0xA0U, 0x00U, 0x84U, 0x00U, 0xFFU, 0xFFU, 0xFDU, 0x00U, 0x03U, 0xE9U, 0x41U, 0xA5U };
        CHECK(cancelUnitCall(1001U) == expected);
    }
}

/*
** Operator commands of the host REST interface (page, radio check, inhibit and uninhibit), sourced by the FNE reserved
**  address $FFFFFC of this system ($BB800.$001). Abbreviated CALL_ALRT (AABC-E 6.2.4.1): octet 0 = $9F; octets 2-3
**  reserved; 4-6 Target Address; 7-9 Source Address. Abbreviated EXT_FNCT_CMD (6.2.6.1): octet 0 = $A4; octets 2-3
**  Extended Function; 4-6 Argument; 7-9 Target Address. The extended formats follow the layouts written out above
**  (6.2.4.2, 6.2.6.2); a system source is named by this system's WACN ID and System ID and Source ID $FFFFFC. Every CRC
**  was computed independently of the encoder.
*/
TEST_CASE("P25 operator commands of the host REST interface take the extended format to a roaming SU",
    "[p25][host][roaming][air][conformance][rest]")
{
    using namespace p25::defines;

    const AirSiteDataGuard siteDataGuard;
    AirP25Harness harness(true);
    const uint32_t wuid = harness.serveRoamer(0xBB800U, 0x002U, 2002U);
    REQUIRE(wuid == POOL_START);
    HostTestHooks::p25RegisterUnit(*harness.m_control, 1001U);
    HostTestHooks::p25RegisterUnit(*harness.m_control, wuid);
    harness.drainFrames();

    SECTION("Page_Home_Unit_Unchanged") {
        harness.m_control->writeRF_OperatorCallAlert(1001U);
        const std::vector<uint8_t> expected = { 0x9FU, 0x00U, 0x00U, 0x00U, 0x00U, 0x03U, 0xE9U, 0xFFU, 0xFFU, 0xFCU, 0xA2U, 0xACU };
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* alert = findTSBK(tsbks, TSBKO::IOSP_CALL_ALRT);
        REQUIRE(alert != nullptr);
        CHECK(*alert == expected);
    }

    SECTION("Page_Roamer_Extended") {
        // header: Target Address $E00000, two blocks, opcode $1F, Source WACN ID $BB800 b19-b4; first block: WACN b3-b0 and
        //  System ID $001, Source ID $FFFFFC, five reserved octets, Source Address b23-b8; last block: Source Address
        //  b7-b0, target WACN ID $BB800 and System ID $002, Target ID 2002
        harness.m_control->writeRF_OperatorCallAlert(wuid);
        const std::vector<uint8_t> expected = {
            0x37U, 0xFDU, 0x00U, 0xE0U, 0x00U, 0x00U, 0x82U, 0x1FU, 0xBBU, 0x80U, 0x10U, 0x5AU,
            0x00U, 0x01U, 0xFFU, 0xFFU, 0xFCU, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0xFFU, 0xFFU,
            0xFCU, 0xBBU, 0x80U, 0x00U, 0x02U, 0x00U, 0x07U, 0xD2U, 0x7FU, 0xBFU, 0xC8U, 0x42U };
        CHECK(drainAMBT(*harness.m_control, TSBKO::IOSP_CALL_ALRT) == expected);
    }

    struct Command {
        uint32_t func;
        uint8_t homeCrc[2U];
        uint8_t roamerCrc[4U];
    };
    const Command commands[] = {
        { ExtendedFunctions::CHECK, { 0x68U, 0xC8U }, { 0xB4U, 0xB0U, 0x55U, 0xF2U } },
        { ExtendedFunctions::UNINHIBIT, { 0xDEU, 0x21U }, { 0xC1U, 0xCAU, 0x12U, 0x90U } },
        { ExtendedFunctions::INHIBIT, { 0x66U, 0x40U }, { 0x88U, 0xC7U, 0x75U, 0x1DU } },
    };

    for (const Command& cmd : commands) {
        const uint8_t op = (uint8_t)(cmd.func & 0xFFU);

        DYNAMIC_SECTION("Home_Unit_Unchanged_op_" << (uint32_t)op) {
            REQUIRE(harness.m_control->writeRF_OperatorExtFunc(cmd.func, WUID_FNE, 1001U));
            const std::vector<uint8_t> expected = { 0xA4U, 0x00U, 0x00U, op, 0xFFU, 0xFFU, 0xFCU, 0x00U, 0x03U, 0xE9U,
                cmd.homeCrc[0U], cmd.homeCrc[1U] };
            const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
            const std::vector<uint8_t>* aired = findTSBK(tsbks, TSBKO::IOSP_EXT_FNCT);
            REQUIRE(aired != nullptr);
            CHECK(*aired == expected);
        }

        DYNAMIC_SECTION("Roamer_Extended_op_" << (uint32_t)op) {
            const std::vector<uint8_t> expected = {
                0x37U, 0xFDU, 0x00U, 0xE0U, 0x00U, 0x00U, 0x81U, 0x24U, 0xBBU, 0x80U, 0xBEU, 0xD2U,
                0x00U, 0x01U, 0x00U, op, 0xFFU, 0xFFU, 0xFCU, 0x00U, cmd.roamerCrc[0U], cmd.roamerCrc[1U], cmd.roamerCrc[2U],
                cmd.roamerCrc[3U] };
            if (cmd.func == ExtendedFunctions::CHECK) {
                REQUIRE(harness.m_control->writeRF_OperatorExtFunc(cmd.func, WUID_FNE, wuid));
                CHECK(drainAMBT(*harness.m_control, TSBKO::IOSP_EXT_FNCT, 1U) == expected);
            }
            else {
                // inhibit and uninhibit of a roamer go through its home and are never aired here on their own: the
                //  command is sent to the FNE and nothing is aired for it
                CHECK(harness.m_control->writeRF_OperatorExtFunc(cmd.func, WUID_FNE, wuid));
                CHECK(drainAMBT(*harness.m_control, TSBKO::IOSP_EXT_FNCT, 1U).empty());

                // the home's delivery of the operator's request (source this system's General FNE address) airs the
                //  same octets
                network::roaming::SuppDataMessage msg;
                msg.subFunc = network::NET_SUBFUNC::ROAM_SD_REQ;
                msg.txnId = 0x00000A01U;
                msg.tagSeq = 0x00000A01U;
                msg.tagRfss = { 0xBB800U, 0x001U, 1U };
                msg.source = { 0xBB800U, 0x001U, WUID_FNE };
                msg.destUnit = { 0xBB800U, 0x002U, 2002U };
                msg.function = (cmd.func == ExtendedFunctions::INHIBIT) ? network::roaming::SuppDataFunction::RADIO_INHIBIT :
                    network::roaming::SuppDataFunction::RADIO_UNINHIBIT;
                msg.targetRole = network::roaming::SuppDataRole::CALLED_SERVING;
                uint8_t buffer[network::roaming::MSG_ROAM_SD_MAX_LEN];
                const uint32_t len = network::roaming::P25RoamingSuppData::encode(msg, buffer, sizeof(buffer));
                REQUIRE(len > 0U);
                HostTestHooks::p25SuppData(*harness.m_control)->processNetwork(network::NET_SUBFUNC::ROAM_SD_REQ, buffer, len);
                CHECK(drainAMBT(*harness.m_control, TSBKO::IOSP_EXT_FNCT, 1U) == expected);
            }
        }
    }

    SECTION("Individual_Regroup_Not_Sent_To_A_Roamer") {
        // no extended format of the manufacturer's regroup functions is defined; the command is refused, nothing aired
        CHECK_FALSE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::DYN_REGRP_REQ, TALKGROUP, wuid));
        CHECK_FALSE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::DYN_REGRP_CANCEL, 0U, wuid));
        CHECK(drainTSBKs(*harness.m_control).empty());

        // an own unit still gets it
        CHECK(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::DYN_REGRP_REQ, TALKGROUP, 1001U));
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* aired = findTSBK(tsbks, TSBKO::IOSP_EXT_FNCT);
        REQUIRE(aired != nullptr);
        const uint32_t target = GET_UINT24(aired->data(), 7U);
        CHECK(target == 1001U);
    }
}
