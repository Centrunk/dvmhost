// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Bryan Biedenkapp, N2PLL
 *
 */
#include "host/Defines.h"
#include "common/lookups/ChannelLookup.h"
#include "common/lookups/IdenTableLookup.h"
#include "common/lookups/RSSIInterpolator.h"
#include "common/lookups/RadioIdLookup.h"
#include "common/lookups/RadioAliasLookup.h"
#include "common/lookups/TalkgroupRulesLookup.h"
#include "common/network/NetRPC.h"
#include "common/network/Network.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingCall.h"
#include "common/network/roaming/P25RoamingGroupCall.h"
#include "common/network/roaming/P25RoamingSuppData.h"
#include "common/network/RTPFNEHeader.h"
#include "common/edac/CRC.h"
#include "common/edac/Trellis.h"
#include "common/Utils.h"
#include "common/p25/P25Defines.h"
#include "common/p25/P25Utils.h"
#include "common/p25/data/Assembler.h"
#include "common/p25/data/ConventionalRegistration.h"
#include "common/p25/NID.h"
#include "common/p25/Audio.h"
#include "common/p25/data/DataHeader.h"
#include "common/p25/data/LowSpeedData.h"
#include "common/p25/lc/LC.h"
#include "common/p25/lc/MotTalkerAlias.h"
#include "common/p25/lc/tdulc/LC_TDULC_RAW.h"
#include "common/p25/lc/tdulc/TDULCFactory.h"
#include "common/p25/lc/TSBK.h"
#include "common/p25/lc/tsbk/IOSP_EXT_FNCT.h"
#include "common/p25/lc/tsbk/TSBKFactory.h"
#include "common/p25/sndcp/SNDCPCtxActRequest.h"
#include "common/Utils.h"
#include "host/p25/lookups/P25WuidLookup.h"
#include "host/modem/Modem.h"
#include "modem/port/IModemPort.h"
#include "host/HostTestHooks.h"

#include <catch2/catch_test_macros.hpp>
#include <algorithm>
#include <atomic>
#include <catch2/generators/catch_generators.hpp>
#include <chrono>
#include <cstring>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

extern network::NetRPC* g_RPC;
#include "host/p25/Control.h"
#include "host/p25/GroupCallControl.h"
#include "host/p25/SuppDataControl.h"
#include "host/p25/UnitCallControl.h"

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

// LDU1_1K payload bytes from firmware calibration constants (without leading control byte).
static const uint8_t CAL_P25_LDU1_1K[p25::defines::P25_LDU_FRAME_LENGTH_BYTES] = {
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

// LDU2_1K payload bytes from firmware calibration constants (without leading control byte).
static const uint8_t CAL_P25_LDU2_1K[p25::defines::P25_LDU_FRAME_LENGTH_BYTES] = {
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
 * @brief Saves the static TSBK site data on construction and restores it on destruction, so a test that changes it
 *  leaves it as it found it even when a REQUIRE ends the test early.
 * @ingroup host_p25
 */
class TSBKSiteDataGuard {
public:
    /**
     * @brief Initializes a new instance of the TSBKSiteDataGuard class, saving the current TSBK site data.
     */
    TSBKSiteDataGuard() : m_previous(p25::lc::TSBK::getSiteData()) { /* stub */ }
    /**
     * @brief Finalizes an instance of the TSBKSiteDataGuard class, restoring the saved TSBK site data.
     */
    ~TSBKSiteDataGuard() { p25::lc::TSBK::setSiteData(m_previous); }

    /**
     * @brief Copying is not allowed; the guard restores the site data exactly once.
     */
    TSBKSiteDataGuard(const TSBKSiteDataGuard&) = delete;
    /**
     * @brief Copy assignment is not allowed; the guard restores the site data exactly once.
     * @returns TSBKSiteDataGuard& Not applicable; the operator is deleted.
     */
    TSBKSiteDataGuard& operator=(const TSBKSiteDataGuard&) = delete;

private:
    /** @brief TSBK site data in effect when the guard was constructed. */
    const p25::SiteData m_previous;
};

// ---------------------------------------------------------------------------
//  Global Functions
// ---------------------------------------------------------------------------
namespace {

/**
 * @brief Builds one P25 talkgroup rule for controller admission tests.
 * @param tgId Talkgroup ID.
 * @param permittedRIDs RIDs admitted to the talkgroup.
 * @returns TalkgroupRuleGroupVoice Test rule.
 */
lookups::TalkgroupRuleGroupVoice admissionRule(uint32_t tgId, const std::vector<uint32_t>& permittedRIDs)
{
    lookups::TalkgroupRuleGroupVoiceSource source;
    source.tgId(tgId);
    source.tgSlot(0U);

    lookups::TalkgroupRuleConfig config;
    config.active(true);
    config.permittedRIDs(permittedRIDs);

    lookups::TalkgroupRuleGroupVoice rule;
    rule.source(source);
    rule.config(config);
    return rule;
}

/**
 * @brief Helper function to calculate the number of timer ticks needed to expire a given timer.
 * @param timer The timer for which to calculate the expiration ticks.
 * @returns uint32_t The number of timer ticks needed to expire the timer.
 */
uint32_t expireTimerTicks(const Timer& timer)
{
    return (timer.getTimeout() + 1U) * 1000U;
}

/**
 * @brief Finds an available loopback UDP port.
 * @returns uint16_t A free UDP port, or 0 on failure.
 */
uint16_t reserveLoopbackPort()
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
 * @brief Builds a P25 RF frame.
 * @param payload The payload data to include in the frame.
 * @param frame The buffer to store the constructed frame.
 */
void buildP25RFFrame(const uint8_t* payload, uint8_t* frame)
{
    frame[0U] = modem::TAG_DATA;
    frame[1U] = 0x01U;
    ::memcpy(frame + 2U, payload, p25::defines::P25_LDU_FRAME_LENGTH_BYTES);
}

/**
 * @brief Reads a big-endian 24-bit field from a buffer.
 * @param buffer Buffer to read from.
 * @param offset Offset of the first byte of the field.
 * @returns uint32_t Decoded value.
 */
uint32_t getUint24(const uint8_t* buffer, uint32_t offset)
{
    // GET_UINT24 expands to an unparenthesized expression with a trailing semicolon, so it cannot be used inside CHECK()
    const uint32_t value = GET_UINT24(buffer, offset)
    return value;
}

/**
 * @brief Builds an independently encoded U_REG_REQ ISP TSBK (TIA-102.AABC-D Figure 6.1.16-1).
 * @param netId SUID WACN ID.
 * @param sysId SUID System ID.
 * @param unitId SUID Unit ID.
 * @param raw The buffer to store the constructed TSBK.
 */
void buildUnitRegRequest(uint32_t netId, uint32_t sysId, uint32_t unitId, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_U_REG;
    raw[1U] = p25::defines::MFG_STANDARD;
    raw[2U] = 0x00U;                                                                // Capabilities
    raw[3U] = (netId >> 12) & 0xFFU;                                                // WACN ID (b19-b12)
    raw[4U] = (netId >> 4) & 0xFFU;                                                 // WACN ID (b11-b4)
    raw[5U] = (uint8_t)(((netId & 0x0FU) << 4) + ((sysId >> 8) & 0x0FU));           // WACN ID (b3-b0), System ID (b11-b8)
    raw[6U] = sysId & 0xFFU;                                                        // System ID (b7-b0)
    SET_UINT24(unitId, raw, 7U);                                                    // Source ID
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/**
 * @brief Drains queued RF frames and returns the raw bytes of the last TSDU with the given LCO.
 * @param control P25 controller.
 * @param lco TSBK LCO to match.
 * @param[out] raw Raw TSBK bytes when found.
 * @param[out] pduSeen Set true if a frame other than a TSDU or end of transmission marker (an AMBT/MBT PDU) was drained.
 * @returns bool True if a matching TSDU was found; otherwise, false.
 */
bool drainForTSBK(p25::Control& control, uint8_t lco, uint8_t* raw, bool& pduSeen)
{
    bool found = false;
    pduSeen = false;

    // getFrame() returns 0U when both queues are empty
    uint8_t frame[p25::defines::P25_PDU_FRAME_LENGTH_BYTES + 2U];
    uint32_t len = 0U;
    while ((len = control.getFrame(frame)) > 0U) {
        // the end of transmission marker queued after a TSDU burst is not a PDU
        if (frame[0U] == modem::TAG_EOT) {
            continue;
        }

        if (len != p25::defines::P25_TSDU_FRAME_LENGTH_BYTES + 2U) {
            pduSeen = true;
            continue;
        }

        std::unique_ptr<p25::lc::TSBK> tsbk = p25::lc::tsbk::TSBKFactory::createTSBK(frame + 2U);
        if (tsbk == nullptr || tsbk->getLCO() != lco || tsbk->getDecodedRaw() == nullptr) {
            continue;
        }

        ::memcpy(raw, tsbk->getDecodedRaw(), p25::defines::P25_TSBK_LENGTH_BYTES);
        found = true;
    }

    return found;
}

/**
 * @brief Drains queued RF frames and disassembles the last PDU frame (an AMBT/MBT) found.
 * @param control P25 controller.
 * @param[out] header Decoded PDU header when found.
 * @param[out] userData Decoded PDU user data (the packet length, excluding the packet CRC-32) when found;
 *  at least P25_MAX_PDU_BLOCKS * P25_PDU_CONFIRMED_LENGTH_BYTES + 2 bytes.
 * @returns bool True if a PDU frame was drained and disassembled completely; otherwise, false.
 */
bool drainForPDU(p25::Control& control, p25::data::DataHeader& header, uint8_t* userData)
{
    using namespace p25::defines;
    bool found = false;

    uint8_t frame[P25_PDU_FRAME_LENGTH_BYTES + 2U];
    uint32_t len = 0U;
    while ((len = control.getFrame(frame)) > 0U) {
        if (frame[0U] == modem::TAG_EOT || len == P25_TSDU_FRAME_LENGTH_BYTES + 2U) {
            continue;
        }

        // strip the status symbols, then disassemble each FEC block following the preamble (sync and NID)
        uint8_t bits[P25_PDU_FRAME_LENGTH_BYTES];
        ::memset(bits, 0x00U, sizeof(bits));
        const uint32_t bitLength = p25::P25Utils::decode(frame + 2U, bits, 0U, (len - 2U) * 8U);

        p25::data::Assembler assembler;
        bool complete = false;
        for (uint32_t i = P25_PREAMBLE_LENGTH_BITS; i + P25_PDU_FEC_LENGTH_BITS <= bitLength; i += P25_PDU_FEC_LENGTH_BITS) {
            uint8_t block[P25_PDU_FEC_LENGTH_BYTES];
            ::memset(block, 0x00U, sizeof(block));
            Utils::getBitRange(bits, block, i, P25_PDU_FEC_LENGTH_BITS);
            // disassemble() reports per-block success; getComplete() reports the whole packet
            if (!assembler.disassemble(block, P25_PDU_FEC_LENGTH_BYTES, i == P25_PREAMBLE_LENGTH_BITS)) {
                break;
            }

            complete = assembler.getComplete();
            if (complete) {
                break;
            }
        }

        if (complete) {
            header = assembler.dataHeader;
            assembler.getUserData(userData);
            found = true;
        }
    }

    return found;
}

/**
 * @brief Drains queued RF frames and returns the decoded raw bytes of every TSDU.
 * @param control P25 controller.
 * @returns std::vector<std::vector<uint8_t>> Raw TSBK bytes of the drained TSDUs, in queue order.
 */
std::vector<std::vector<uint8_t>> drainTSBKs(p25::Control& control)
{
    std::vector<std::vector<uint8_t>> tsbks;

    // getFrame() returns 0U when both queues are empty
    uint8_t frame[p25::defines::P25_PDU_FRAME_LENGTH_BYTES + 2U];
    uint32_t len = 0U;
    while ((len = control.getFrame(frame)) > 0U) {
        if (frame[0U] == modem::TAG_EOT || len != p25::defines::P25_TSDU_FRAME_LENGTH_BYTES + 2U) {
            continue;
        }

        std::unique_ptr<p25::lc::TSBK> tsbk = p25::lc::tsbk::TSBKFactory::createTSBK(frame + 2U);
        if (tsbk != nullptr && tsbk->getDecodedRaw() != nullptr) {
            const uint8_t* raw = tsbk->getDecodedRaw();
            tsbks.push_back(std::vector<uint8_t>(raw, raw + p25::defines::P25_TSBK_LENGTH_BYTES));
        }
    }

    return tsbks;
}

/**
 * @brief Alternate multiple block trunking packet disassembled from a drained PDU frame.
 */
struct AiredAMBT {
    p25::data::DataHeader header;               //!< Decoded PDU header.
    std::vector<uint8_t> data;                  //!< Packet user data (data block octets, without the packet CRC-32).
    size_t tsbksBefore = 0U;                    //!< Number of TSDUs drained before this packet.
};

/**
 * @brief Drains queued RF frames, keeping every TSDU's raw bytes and every alternate multiple block trunking packet.
 * @param control P25 controller.
 * @param[out] tsbks Raw TSBK bytes of the drained TSDUs, in queue order.
 * @param[out] ambts Disassembled alternate multiple block trunking packets, in queue order.
 */
static void drainTSBKsAndAMBTs(p25::Control& control, std::vector<std::vector<uint8_t>>& tsbks, std::vector<AiredAMBT>& ambts)
{
    using namespace p25::defines;

    tsbks.clear();
    ambts.clear();

    uint8_t frame[P25_PDU_FRAME_LENGTH_BYTES + 2U];
    uint32_t len = 0U;
    for (uint32_t round = 0U; round < 64U; round++) {
        // a PDU held by the native modem pacing guard is dispatched once the guard has run out (750 ms)
        if (round > 0U) {
            if (!HostTestHooks::p25RFPDUPaced(control)) {
                break;
            }

            HostTestHooks::p25ClockData(control, 750U);
        }

        while ((len = control.getFrame(frame)) > 0U) {
            if (frame[0U] == modem::TAG_EOT) {
                continue;
            }

            if (len == P25_TSDU_FRAME_LENGTH_BYTES + 2U) {
                std::unique_ptr<p25::lc::TSBK> tsbk = p25::lc::tsbk::TSBKFactory::createTSBK(frame + 2U);
                if (tsbk != nullptr && tsbk->getDecodedRaw() != nullptr) {
                    const uint8_t* raw = tsbk->getDecodedRaw();
                    tsbks.push_back(std::vector<uint8_t>(raw, raw + P25_TSBK_LENGTH_BYTES));
                }
                continue;
            }

            uint8_t bits[P25_PDU_FRAME_LENGTH_BYTES];
            ::memset(bits, 0x00U, sizeof(bits));
            const uint32_t bitLength = p25::P25Utils::decode(frame + 2U, bits, 0U, (len - 2U) * 8U);

            p25::data::Assembler assembler;
            bool complete = false;
            for (uint32_t i = P25_PREAMBLE_LENGTH_BITS; i + P25_PDU_FEC_LENGTH_BITS <= bitLength; i += P25_PDU_FEC_LENGTH_BITS) {
                uint8_t block[P25_PDU_FEC_LENGTH_BYTES];
                ::memset(block, 0x00U, sizeof(block));
                Utils::getBitRange(bits, block, i, P25_PDU_FEC_LENGTH_BITS);
                if (!assembler.disassemble(block, P25_PDU_FEC_LENGTH_BYTES, i == P25_PREAMBLE_LENGTH_BITS)) {
                    break;
                }

                complete = assembler.getComplete();
                if (complete) {
                    break;
                }
            }

            if (complete && assembler.dataHeader.getFormat() == PDUFormatType::AMBT) {
                uint8_t userData[P25_MAX_PDU_BLOCKS * P25_PDU_CONFIRMED_LENGTH_BYTES + 2U];
                ::memset(userData, 0x00U, sizeof(userData));
                const uint32_t userLen = assembler.getUserData(userData);

                AiredAMBT ambt;
                ambt.header = assembler.dataHeader;
                ambt.data.assign(userData, userData + userLen);
                ambt.tsbksBefore = tsbks.size();
                ambts.push_back(ambt);
            }
        }
    }

    // a PDU written within the native-modem guard of the last one would wait for the guard
    HostTestHooks::p25SetRFPDUPacing(control, 0U);
}

/**
 * @brief Finds the first drained alternate multiple block trunking packet with the given opcode.
 * @param ambts Drained packets.
 * @param opcode Alternate trunking opcode (header octet 7, b5-b0).
 * @returns const AiredAMBT* The packet, or nullptr when none was aired.
 */
static const AiredAMBT* findAMBT(const std::vector<AiredAMBT>& ambts, uint8_t opcode)
{
    for (const AiredAMBT& ambt : ambts) {
        if (ambt.header.getAMBTOpcode() == opcode) {
            return &ambt;
        }
    }

    return nullptr;
}

/**
 * @brief Checks the identities of an extended format two block OSP (ACK_RSP_FNE, CALL_ALRT, MSG_UPDT, STS_UPDT,
 *  STS_Q): header target address and source WACN ID b19-b4; data octets 0-1 source WACN ID b3-b0 and System ID, 2-4
 *  Source ID, 10-12 Source Address, 13-16 target WACN ID and System ID, 17-19 Target ID.
 * @param ambt Drained packet.
 * @param targetAddress Expected Target Address.
 * @param srcNetId Expected source WACN ID.
 * @param srcSysId Expected source System ID.
 * @param srcUnitId Expected Source ID.
 * @param srcAddress Expected Source Address (0 for "No unit").
 * @param dstNetId Expected target WACN ID.
 * @param dstSysId Expected target System ID.
 * @param dstUnitId Expected Target ID.
 */
static void checkExtendedOSP(const AiredAMBT& ambt, uint32_t targetAddress, uint32_t srcNetId, uint32_t srcSysId, uint32_t srcUnitId,
    uint32_t srcAddress, uint32_t dstNetId, uint32_t dstSysId, uint32_t dstUnitId)
{
    REQUIRE(ambt.data.size() >= 20U);
    CHECK(ambt.header.getOutbound());
    CHECK(ambt.header.getMFId() == p25::defines::MFG_STANDARD);
    CHECK(ambt.header.getBlocksToFollow() == 2U);
    CHECK(ambt.header.getLLId() == targetAddress);
    CHECK(((uint32_t)ambt.header.getAMBTField8() << 12 | (uint32_t)ambt.header.getAMBTField9() << 4 | (ambt.data[0U] >> 4)) == srcNetId);
    CHECK((((uint32_t)(ambt.data[0U] & 0x0FU) << 8) | ambt.data[1U]) == srcSysId);
    CHECK(getUint24(ambt.data.data(), 2U) == srcUnitId);
    CHECK(getUint24(ambt.data.data(), 10U) == srcAddress);
    CHECK((getUint24(ambt.data.data(), 13U) >> 4) == dstNetId);
    CHECK((getUint24(ambt.data.data(), 14U) & 0xFFFU) == dstSysId);
    CHECK(getUint24(ambt.data.data(), 17U) == dstUnitId);
}

/**
 * @brief Drains queued RF frames and returns whether an alternate multiple block trunking packet with the given opcode
 *  was aired.
 * @param control P25 controller.
 * @param opcode Alternate trunking opcode (header octet 7, b5-b0).
 * @returns bool True if such a packet was aired; otherwise, false.
 */
static bool airedAMBT(p25::Control& control, uint8_t opcode)
{
    std::vector<std::vector<uint8_t>> tsbks;
    std::vector<AiredAMBT> ambts;
    drainTSBKsAndAMBTs(control, tsbks, ambts);
    return findAMBT(ambts, opcode) != nullptr;
}

/**
 * @brief Finds the last drained TSBK with the given LCO.
 * @param tsbks Drained raw TSBKs.
 * @param lco LCO to find.
 * @returns const std::vector<uint8_t>* Raw TSBK bytes, or nullptr if no TSBK has the LCO.
 */
const std::vector<uint8_t>* findTSBK(const std::vector<std::vector<uint8_t>>& tsbks, uint8_t lco)
{
    const std::vector<uint8_t>* found = nullptr;
    for (const auto& tsbk : tsbks) {
        if ((tsbk[0U] & 0x3FU) == lco) {
            found = &tsbk;
        }
    }

    return found;
}

/**
 * @brief Builds an independently encoded U_DE_REG_REQ ISP TSBK (TIA-102.AABC-D Figure 6.1.17-1).
 * @param netId SUID WACN ID.
 * @param sysId SUID System ID.
 * @param unitId Source ID (SUID Unit ID).
 * @param raw The buffer to store the constructed TSBK.
 */
void buildUnitDeregRequest(uint32_t netId, uint32_t sysId, uint32_t unitId, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::ISP_U_DEREG_REQ;
    raw[1U] = p25::defines::MFG_STANDARD;
    raw[2U] = 0x00U;                                                                // Reserved
    raw[3U] = (netId >> 12) & 0xFFU;                                                // WACN ID (b19-b12)
    raw[4U] = (netId >> 4) & 0xFFU;                                                 // WACN ID (b11-b4)
    raw[5U] = (uint8_t)(((netId & 0x0FU) << 4) + ((sysId >> 8) & 0x0FU));           // WACN ID (b3-b0), System ID (b11-b8)
    raw[6U] = sysId & 0xFFU;                                                        // System ID (b7-b0)
    SET_UINT24(unitId, raw, 7U);                                                    // Source ID
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/** 
 * @brief Builds an independently encoded UU VCH request TSBK.
 * @param srcId The ID of the source.
 * @param dstId The ID of the destination.
 * @param raw The buffer to store the constructed TSBK.
 */
void buildUUVchRequest(uint32_t srcId, uint32_t dstId, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_UU_VCH;
    raw[1U] = p25::defines::MFG_STANDARD;
    raw[2U] = 0x04U;
    SET_UINT24(dstId, raw, 4U);
    SET_UINT24(srcId, raw, 7U);
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/**
 * @brief Builds an independently encoded CALL_ALRT_REQ ISP TSBK.
 * @param srcId Source Address.
 * @param dstId Target Address.
 * @param raw The buffer to store the constructed TSBK.
 */
void buildCallAlertRequest(uint32_t srcId, uint32_t dstId, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_CALL_ALRT;
    raw[1U] = p25::defines::MFG_STANDARD;
    SET_UINT24(dstId, raw, 4U);                                                     // Target Address
    SET_UINT24(srcId, raw, 7U);                                                     // Source Address
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/**
 * @brief Builds an independently encoded abbreviated GRP_AFF_REQ ISP TSBK (TIA-102.AABC-D Figure 6.1.9-1).
 * @param srcId Source Address (WUID).
 * @param sysId Group home System ID.
 * @param groupId Group ID.
 * @param raw The buffer to store the constructed TSBK.
 */
void buildGroupAffRequest(uint32_t srcId, uint32_t sysId, uint16_t groupId, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_GRP_AFF;
    raw[1U] = p25::defines::MFG_STANDARD;
    raw[3U] = (sysId >> 8) & 0x0FU;                                                 // System ID (b11-b8)
    raw[4U] = sysId & 0xFFU;                                                        // System ID (b7-b0)
    raw[5U] = (groupId >> 8) & 0xFFU;                                               // Group ID
    raw[6U] = groupId & 0xFFU;
    SET_UINT24(srcId, raw, 7U);                                                     // Source Address
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/** 
 * @brief Builds an independently encoded UU ANS response ISP TSBK. 
 * @param responderId The ID of the responder.
 * @param callerId The ID of the caller.
 * @param response The response code.
 * @param raw The buffer to store the constructed TSBK.
 */
void buildUUAnswerResponse(uint32_t responderId, uint32_t callerId, uint8_t response, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_UU_ANS;
    raw[1U] = p25::defines::MFG_STANDARD;
    raw[2U] = 0x04U;
    raw[3U] = response;
    SET_UINT24(callerId, raw, 4U);
    SET_UINT24(responderId, raw, 7U);
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/**
 * @brief Builds an independently encoded cancel service request ISP TSBK.
 * @param srcId RID cancelling the service.
 * @param serviceType Service opcode being cancelled.
 * @param raw The buffer to store the constructed TSBK.
 */
void buildCancelServiceRequest(uint32_t srcId, uint8_t serviceType, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::ISP_CAN_SRV_REQ;
    raw[1U] = p25::defines::MFG_STANDARD;
    raw[2U] = serviceType & 0x3FU;
    SET_UINT24(srcId, raw, 7U);
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/**
 * @brief Builds an independently encoded emergency alarm request ISP TSBK.
 * @param srcId RID declaring the emergency alarm.
 * @param dstId Group associated with the emergency alarm.
 * @param specialInfo1 Emergency Special Information octet 1.
 * @param specialInfo2 Emergency Special Information octet 2.
 * @param raw Buffer to store the constructed TSBK.
 */
void buildEmergencyAlarmRequest(uint32_t srcId, uint16_t dstId, uint8_t specialInfo1,
    uint8_t specialInfo2, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::ISP_EMERG_ALRM_REQ;
    raw[1U] = p25::defines::MFG_STANDARD;
    raw[2U] = specialInfo1;
    raw[3U] = specialInfo2;
    SET_UINT16(dstId, raw, 5U);
    SET_UINT24(srcId, raw, 7U);
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/**
 * @brief Builds an independently encoded emergency alarm cancellation ISP TSBK.
 * @param srcId RID cancelling its emergency alarm.
 * @param dstId Group associated with the emergency alarm.
 * @param raw Buffer to store the constructed TSBK.
 */
void buildEmergencyAlarmCancel(uint32_t srcId, uint16_t dstId, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::ISP_CAN_SRV_REQ;
    raw[1U] = p25::defines::MFG_STANDARD;
    raw[2U] = 0x80U | p25::defines::TSBKO::ISP_EMERG_ALRM_REQ;
    raw[3U] = 0x00U;
    raw[4U] = 0x80U;
    SET_UINT16(dstId, raw, 5U);
    SET_UINT24(srcId, raw, 7U);
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/** Builds an independently encoded group emergency cancellation ISP TSBK (TIA-102.AABD-B 11.3.4.1: CAN_SRV_REQ, AIV
    set, service type group voice %000000, reason $00, additional information with the emergency bit and the group). */
void buildGroupEmergencyCancel(uint32_t srcId, uint16_t dstId, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | 0x23U;                                                        // last block, CAN_SRV_REQ
    raw[1U] = p25::defines::MFG_STANDARD;
    raw[2U] = 0x80U | 0x00U;                                                        // AIV, service type group voice
    raw[3U] = 0x00U;                                                                // reason code
    raw[4U] = 0x80U;                                                                // emergency bit
    SET_UINT16(dstId, raw, 5U);                                                     // group address
    SET_UINT24(srcId, raw, 7U);                                                     // source address
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/** Builds an independently encoded UU ANS request OSP TSBK. */
void buildUUAnswerRequest(uint32_t callerId, uint32_t calledId, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_UU_ANS;
    raw[1U] = p25::defines::MFG_STANDARD;
    raw[2U] = 0x04U;
    SET_UINT24(calledId, raw, 4U);
    SET_UINT24(callerId, raw, 7U);
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

} // namespace

// ---------------------------------------------------------------------------
//  Class Declaration
// ---------------------------------------------------------------------------

/**
 * @brief Dummy implementation of a modem port for testing purposes.
 */
class P25TestModemPort final : public modem::port::IModemPort {
public:
    /**
     * @brief Finalizes the instance of the P25TestModemPort class.
     */
    ~P25TestModemPort() override = default;

    /**
     * @brief Opens the modem port.
     * @returns bool True if the modem port was successfully opened, false otherwise.
     */
    bool open() override { return true; }

    /**
     * @brief Reads data from the modem port.
     * @param buffer The buffer to store the read data.
     * @param length The number of bytes to read.
     * @returns int The number of bytes actually read.
     */
    int read(uint8_t* buffer, uint32_t length) override 
    { 
        (void)buffer; 
        (void)length; 
        return 0; 
    }

    /**
     * @brief Writes data to the modem port.
     * @param buffer The buffer containing the data to write.
     * @param length The number of bytes to write.
     * @returns int The number of bytes actually written.
     */
    int write(const uint8_t* buffer, uint32_t length) override 
    { 
        (void)buffer; 
        return static_cast<int>(length); 
    }
    
    /**
     * @brief Closes the modem port.
     */
    void close() override {}
};

// ---------------------------------------------------------------------------
//  Class Declaration
// ---------------------------------------------------------------------------

/**
 * @brief Lightweight network test double that records P25 reset calls.
 */
class P25TestNetwork final : public network::Network {
public:
    /**
     * @brief One captured ROAMING write.
     * @ingroup host_p25
     */
    struct RoamingWrite {
        uint8_t subFunc = 0U;                   //!< ROAMING sub-function.
        std::vector<uint8_t> data;              //!< Encoded message.
    };

    /**
     * @brief One captured SUID announcement entry.
     * @ingroup host_p25
     */
    struct SuidAnnouncementWrite {
        uint8_t subFunc = 0U;                   //!< Announcement sub-function.
        network::roaming::SUID suid;            //!< Announced SUID.
        uint32_t talkgroup = 0U;                //!< Local talkgroup (affiliations).
    };

    /**
     * @brief One captured P25 TSDU write.
     * @ingroup host_p25
     */
    struct TSDUWrite {
        uint8_t lco = 0U;                       //!< LCO decoded from the trunking block.
        uint8_t controlByte = 0U;               //!< Message header control byte.
        uint32_t srcId = 0U;                    //!< Link control source (message header Unit ID).
        uint32_t dstId = 0U;                    //!< Link control destination.
        uint32_t netId = 0U;                    //!< Link control WACN ID (message header when flagged).
        uint32_t sysId = 0U;                    //!< Link control System ID (message header when flagged).
        uint32_t blockSrcId = 0U;               //!< Source address decoded from the trunking block.
        uint32_t blockDstId = 0U;               //!< Destination address decoded from the trunking block.
    };

    /**
     * @brief One captured grant release.
     * @ingroup host_p25
     */
    struct GrantReleaseWrite {
        uint32_t srcId = 0U;                    //!< Source radio ID (home Unit ID when the system is given).
        uint32_t dstId = 0U;                    //!< Destination ID.
        bool unitToUnit = false;                //!< Flag indicating an individual-call grant.
        uint32_t netId = 0U;                    //!< Source home WACN ID (0 = own system).
        uint32_t sysId = 0U;                    //!< Source home System ID (0 = own system).
    };

    /**
     * @brief Initializes a new instance of the P25TestNetwork class.
     * @param localPort The local port number.
     * @param peerId The peer ID.
     */
    P25TestNetwork(uint16_t localPort = 0U, uint32_t peerId = 1U, bool disallowUnitToUnit = false) :
        network::Network("127.0.0.1", 1U, localPort, peerId, "test", true, true, false, true, false, false, true, true, false, false, false, false, disallowUnitToUnit),
        m_resetP25Count(0U),
        m_lastTSDUControlByte(0U),
        m_lastTSDULCO(0U),
        m_tsduWriteCount(0U),
        m_announcedIds(),
        m_unitRegProtocols(),
        m_unitDeregProtocols(),
        m_bulkAnnounceCount(0U),
        m_lastTSDULC(),
        m_lastTSDUBlockSrcId(0U),
        m_voiceWriteCount(0U),
        m_lastVoiceLC(),
        m_lastVoiceControlByte(0U),
        m_talkerWriteCount(0U),
        m_lastTalkerDuid(p25::defines::DUID::HDU),
        m_lastTalker(),
        m_tduWriteCount(0U),
        m_lastTDULC(),
        m_lastTDUControlByte(0U),
        m_tdulcWriteCount(0U),
        m_lastTDULCWriteLC(),
        m_lastTDULCControlByte(0U),
        m_grantReleases(),
        m_pduWriteCount(0U),
        m_roamingWrites(),
        m_announcedSuids(),
        m_suidAnnouncements(),
        m_tsduWrites()
    {
        // keep protocol gates deterministic for this P25-focused harness
        m_dmrEnabled = false;
        m_p25Enabled = true;
        m_nxdnEnabled = false;
        m_analogEnabled = false;
    }

    /** @brief Marks the test network as ready to accept outbound frames. */
    void activateForTest() { m_status = network::NET_STAT_RUNNING; }

    /**
     * @brief Checks whether the roaming identity would be offered in the RPTC configuration.
     * @returns bool True if the configuration carries the P25 roaming object; otherwise, false.
     */
    bool offersRoamingIdentity() const
    {
        json::object config;
        appendP25RoamingConfig(config);
        return config.find("p25Roaming") != config.end();
    }

    /**
     * @brief Checks whether the offered identity also offers P25 roaming.
     * @returns bool True if the P25 roaming object is carried without a false roaming member; otherwise, false.
     */
    bool offersRoaming() const
    {
        json::object config;
        appendP25RoamingConfig(config);

        network::roaming::RoamingPeerConfig peer;
        return network::roaming::P25Roaming::parseConfig(config, peer) && peer.roaming;
    }

    /**
     * @brief Checks whether the P25 roaming message callback is installed.
     * @returns bool True if a callback is installed; otherwise, false.
     */
    bool hasRoamingCallback() const { return static_cast<bool>(m_p25RoamingCallback); }

    /** @brief Gets the next outbound packet sequence value. */
    uint16_t outboundSequence() const { return m_pktSeq; }

    /**
     * @brief Queues a P25 voice frame directly into the receive ring buffer.
     * @param control Link control carried by the frame.
     * @param duid P25 data-unit identifier to queue.
     * @param controlByte Message header control byte.
     * @param corruptLDU1Frames Flag indicating every DFSI voice frame of an LDU1 is corrupted (its frame type cleared),
     *  so the receiver finds none of them and keeps the link control of the message header.
     */
    void queueVoice(const p25::lc::LC& control, p25::defines::DUID::E duid, uint8_t controlByte = 0U, bool corruptLDU1Frames = false)
    {
        p25::data::LowSpeedData lsd;
        uint32_t length = 0U;
        UInt8Array message = duid == p25::defines::DUID::LDU1 ?
            createP25_LDU1Message(length, control, lsd, CAL_P25_LDU1_1K,
                p25::defines::FrameType::DATA_UNIT, controlByte) :
            createP25_LDU2Message(length, control, lsd, CAL_P25_LDU2_1K, controlByte);
        REQUIRE(message != nullptr);
        REQUIRE(length > 0U);

        if (corruptLDU1Frames && duid == p25::defines::DUID::LDU1) {
            // the DFSI voice frames follow the 24-byte message header, each led by its frame type
            const uint32_t frameLengths[9U] = { P25DFSIDEF::DFSI_LDU1_VOICE1_FRAME_LENGTH_BYTES, P25DFSIDEF::DFSI_LDU1_VOICE2_FRAME_LENGTH_BYTES,
                P25DFSIDEF::DFSI_LDU1_VOICE3_FRAME_LENGTH_BYTES, P25DFSIDEF::DFSI_LDU1_VOICE4_FRAME_LENGTH_BYTES,
                P25DFSIDEF::DFSI_LDU1_VOICE5_FRAME_LENGTH_BYTES, P25DFSIDEF::DFSI_LDU1_VOICE6_FRAME_LENGTH_BYTES,
                P25DFSIDEF::DFSI_LDU1_VOICE7_FRAME_LENGTH_BYTES, P25DFSIDEF::DFSI_LDU1_VOICE8_FRAME_LENGTH_BYTES,
                P25DFSIDEF::DFSI_LDU1_VOICE9_FRAME_LENGTH_BYTES };
            uint32_t offset = 24U;
            for (uint32_t i = 0U; i < 9U; i++) {
                REQUIRE(offset < length);
                message[offset] = 0x00U;
                offset += frameLengths[i];
            }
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
     * @brief Activates the loopback network connection.
     * @param remoteAddress The remote address to connect to.
     * @param remotePort The remote port to connect to.
     * @returns bool True if the loopback network connection was successfully activated, false otherwise.
     */
    bool activateLoopback(const std::string& remoteAddress, uint16_t remotePort)
    {
        if (network::udp::Socket::lookup(remoteAddress, remotePort, m_addr, m_addrLen) != 0) {
            return false;
        }

        if (!m_socket->open(m_addr.ss_family)) {
            return false;
        }

        m_enabled = true;
        m_status = network::NET_STAT_RUNNING;
        return true;
    }

    /**
     * @brief Sends a P25 LDU1 frame.
     * @param targetPeerId The target peer ID.
     * @param streamId The stream ID.
     * @param seq The sequence number.
     * @param srcId The source ID.
     * @param dstId The destination ID.
     * @param controlByte Message header control byte.
     * @param lco Link control opcode (group voice unless given).
     * @param netId Home WACN ID put in the header of a frame flagged NET_CTRL_SRC_SUID or NET_CTRL_DST_SUID (0 = this site's).
     * @param sysId Home System ID put in the header of a frame flagged NET_CTRL_SRC_SUID or NET_CTRL_DST_SUID (0 = this site's).
     * @returns bool True if the frame was successfully sent, false otherwise.
     */
    bool sendP25LDU1Frame(uint32_t targetPeerId, uint32_t streamId, uint16_t seq, uint32_t srcId, uint32_t dstId,
        uint8_t controlByte = 0x00U, uint8_t lco = p25::defines::LCO::GROUP, uint32_t netId = 0U, uint32_t sysId = 0U)
    {
        p25::lc::LC control;
        control.setLCO(lco);
        control.setMFId(p25::defines::MFG_STANDARD);
        control.setSrcId(srcId);
        control.setDstId(dstId);
        if (netId != 0U) {
            control.setNetId(netId);
            control.setSysId(sysId);
        }

        p25::data::LowSpeedData lsd;

        uint32_t messageLength = 0U;
        UInt8Array message = createP25_LDU1Message(messageLength, control, lsd, CAL_P25_LDU1_1K, p25::defines::FrameType::DATA_UNIT, controlByte);
        if (message == nullptr || messageLength == 0U) {
            return false;
        }

        return m_frameQueue->write(message.get(), messageLength, streamId, targetPeerId, m_peerId,
            { network::NET_FUNC::PROTOCOL, network::NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, seq, m_addr, m_addrLen);
    }

    /**
     * @brief Sends a P25 LDU2 frame.
     * @param targetPeerId The target peer ID.
     * @param streamId The stream ID.
     * @param seq The sequence number.
     * @param srcId The source ID.
     * @param dstId The destination ID.
     * @param controlByte Message header control byte.
     * @param lco Link control opcode (group voice unless given).
     * @param netId Home WACN ID put in the header of a frame flagged NET_CTRL_SRC_SUID or NET_CTRL_DST_SUID (0 = this site's).
     * @param sysId Home System ID put in the header of a frame flagged NET_CTRL_SRC_SUID or NET_CTRL_DST_SUID (0 = this site's).
     * @returns bool True if the frame was successfully sent, false otherwise.
     */
    bool sendP25LDU2Frame(uint32_t targetPeerId, uint32_t streamId, uint16_t seq, uint32_t srcId, uint32_t dstId,
        uint8_t controlByte = 0x00U, uint8_t lco = p25::defines::LCO::GROUP, uint32_t netId = 0U, uint32_t sysId = 0U)
    {
        p25::lc::LC control;
        control.setLCO(lco);
        control.setMFId(p25::defines::MFG_STANDARD);
        control.setSrcId(srcId);
        control.setDstId(dstId);
        if (netId != 0U) {
            control.setNetId(netId);
            control.setSysId(sysId);
        }

        p25::data::LowSpeedData lsd;

        uint32_t messageLength = 0U;
        UInt8Array message = createP25_LDU2Message(messageLength, control, lsd, CAL_P25_LDU2_1K, controlByte);
        if (message == nullptr || messageLength == 0U) {
            return false;
        }

        return m_frameQueue->write(message.get(), messageLength, streamId, targetPeerId, m_peerId,
            { network::NET_FUNC::PROTOCOL, network::NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, seq, m_addr, m_addrLen);
    }

    /**
     * @brief Sends a P25 TDU frame.
     * @param targetPeerId The target peer ID.
     * @param streamId The stream ID.
     * @param seq The sequence number.
     * @param srcId The source ID.
     * @param dstId The destination ID.
     * @returns bool True if the frame was successfully sent, false otherwise.
     */
    bool sendP25TDUFrame(uint32_t targetPeerId, uint32_t streamId, uint16_t seq, uint32_t srcId, uint32_t dstId)
    {
        p25::lc::LC control;
        control.setLCO(p25::defines::LCO::GROUP);
        control.setMFId(p25::defines::MFG_STANDARD);
        control.setSrcId(srcId);
        control.setDstId(dstId);

        p25::data::LowSpeedData lsd;

        uint32_t messageLength = 0U;
        UInt8Array message = createP25_TDUMessage(messageLength, control, lsd, 0x00U);
        if (message == nullptr || messageLength == 0U) {
            return false;
        }

        return m_frameQueue->write(message.get(), messageLength, streamId, targetPeerId, m_peerId,
            { network::NET_FUNC::PROTOCOL, network::NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, seq, m_addr, m_addrLen);
    }

    /**
     * @brief Sends one block of a confirmed packet data P25 PDU frame.
     * @param targetPeerId The target peer ID.
     * @param streamId The stream ID.
     * @param seq The sequence number.
     * @param pduLength Length in bytes of the PDU block payload carried by the frame.
     * @returns bool True if the frame was successfully sent, false otherwise.
     */
    bool sendP25PDUFrame(uint32_t targetPeerId, uint32_t streamId, uint16_t seq, uint32_t pduLength)
    {
        p25::data::DataHeader header;
        header.setFormat(p25::defines::PDUFormatType::CONFIRMED);
        header.setSAP(p25::defines::PDUSAP::PACKET_DATA);
        header.setMFId(p25::defines::MFG_STANDARD);
        header.setBlocksToFollow(1U);

        std::vector<uint8_t> pdu(pduLength, 0x5AU);

        uint32_t messageLength = 0U;
        UInt8Array message = createP25_PDUMessage(messageLength, header, 0U, pdu.data(), pduLength);
        if (message == nullptr || messageLength == 0U) {
            return false;
        }

        return m_frameQueue->write(message.get(), messageLength, streamId, targetPeerId, m_peerId,
            { network::NET_FUNC::PROTOCOL, network::NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, seq, m_addr, m_addrLen);
    }

    /**
     * @brief 
     */
    void resetP25() override
    {
        ++m_resetP25Count;
        network::Network::resetP25();
    }

    /**
     * @brief Returns the number of times the P25 subsystem has been reset.
     * @returns uint32_t The number of times the P25 subsystem has been reset.
     */
    uint32_t resetP25Count() const
    {
        return m_resetP25Count;
    }

    /**
     * @brief Returns the currently locked incoming P25 stream ID.
     * @returns uint32_t Active incoming stream lock ID, or 0 when unlocked.
     */
    uint32_t rxP25StreamId() const
    {
        return m_rxP25StreamId;
    }

    /**
     * @brief Records a P25 TSDU write without using the UDP transport.
     * @param control Link control for the TSDU.
     * @param data Encoded TSDU data.
     * @param controlByte Network direction flags.
     * @returns bool Always true.
     */
    bool writeP25TSDU(const p25::lc::LC& control, const uint8_t* data, const uint8_t controlByte = 0U) override
    {
        REQUIRE(data != nullptr);
        m_lastTSDUControlByte = controlByte;
        m_lastTSDULCO = control.getLCO();
        m_lastTSDULC = control;
        ++m_tsduWriteCount;

        // the source address carried inside the trunking block itself
        std::unique_ptr<p25::lc::TSBK> tsbk = p25::lc::tsbk::TSBKFactory::createTSBK(data);
        m_lastTSDUBlockSrcId = (tsbk != nullptr) ? tsbk->getSrcId() : 0xFFFFFFFFU;

        TSDUWrite write;
        write.lco = (tsbk != nullptr) ? tsbk->getLCO() : 0xFFU;
        write.controlByte = controlByte;
        write.srcId = control.getSrcId();
        write.dstId = control.getDstId();
        write.netId = control.getNetId();
        write.sysId = control.getSysId();
        write.blockSrcId = m_lastTSDUBlockSrcId;
        write.blockDstId = (tsbk != nullptr) ? tsbk->getDstId() : 0xFFFFFFFFU;
        m_tsduWrites.push_back(write);
        return true;
    }

    /** @brief Gets every P25 TSDU write in order. */
    const std::vector<TSDUWrite>& tsduWrites() const { return m_tsduWrites; }

    /** @brief Forgets the recorded P25 TSDU writes. */
    void clearTSDUWrites() { m_tsduWrites.clear(); }

    /**
     * @brief Queues a P25 TSDU message carrying one trunking block into the receive ring buffer.
     * @param control Link control naming the message header source, destination and (when flagged) system.
     * @param[in] raw Decoded trunking block (P25_TSBK_LENGTH_BYTES, with its CRC).
     * @param controlByte Message header control byte.
     * @param talker Optional talker written to the talker SUID field; nullptr leaves the packet pad zero.
     */
    void queueTSDU(const p25::lc::LC& control, const uint8_t* raw, uint8_t controlByte, const network::roaming::SUID* talker = nullptr)
    {
        uint8_t fec[p25::defines::P25_TSBK_FEC_LENGTH_BYTES] = { 0U };
        uint8_t encoded[p25::defines::P25_TSDU_FRAME_LENGTH_BYTES] = { 0U };
        edac::Trellis trellis;
        trellis.encode12(raw, fec);
        p25::P25Utils::encode(fec, encoded, 114U, 318U);

        uint32_t length = 0U;
        UInt8Array message = createP25_TSDUMessage(length, control, encoded, controlByte);
        REQUIRE(message != nullptr);
        REQUIRE(length > 0U);
        REQUIRE(length < 254U);
        if (talker != nullptr) {
            REQUIRE(writeP25TalkerSuid(message.get(), length, *talker));
        }

        const uint8_t frameLength = static_cast<uint8_t>(length);
        m_rxP25Data.addData(&frameLength, 1U);
        m_rxP25Data.addData(message.get(), length);
    }

    /**
     * @brief Queues a P25 TDU message into the receive ring buffer.
     * @param control Link control naming the message header source, destination and (when flagged) system.
     * @param controlByte Message header control byte.
     * @param byte13 Message header byte 13 (the group home's deny reason on a group floor denial).
     * @param talker Optional talker written to the talker SUID field; nullptr leaves the packet pad zero.
     */
    void queueTDU(const p25::lc::LC& control, uint8_t controlByte, uint8_t byte13 = 0x00U, const network::roaming::SUID* talker = nullptr)
    {
        p25::data::LowSpeedData lsd;
        uint32_t length = 0U;
        UInt8Array message = createP25_TDUMessage(length, control, lsd, controlByte);
        REQUIRE(message != nullptr);
        REQUIRE(length > 0U);
        REQUIRE(length < 254U);
        message[13U] = byte13;
        if (talker != nullptr) {
            REQUIRE(writeP25TalkerSuid(message.get(), length, *talker));
        }

        const uint8_t frameLength = static_cast<uint8_t>(length);
        m_rxP25Data.addData(&frameLength, 1U);
        m_rxP25Data.addData(message.get(), length);
    }

    /** @brief Gets the link control from the last P25 TSDU write. */
    const p25::lc::LC& lastTSDULC() const { return m_lastTSDULC; }

    /** @brief Gets the source address decoded from the trunking block of the last P25 TSDU write. */
    uint32_t lastTSDUBlockSrcId() const { return m_lastTSDUBlockSrcId; }

    /** @brief Gets the direction flags from the last P25 TSDU write. */
    uint8_t lastTSDUControlByte() const { return m_lastTSDUControlByte; }

    /** @brief Gets the LCO from the last P25 TSDU write. */
    uint8_t lastTSDULCO() const { return m_lastTSDULCO; }

    /** @brief Gets the number of P25 TSDU writes. */
    uint32_t tsduWriteCount() const { return m_tsduWriteCount; }

    /**
     * @brief Records a group affiliation announcement before sending it.
     * @param srcId Source radio ID.
     * @param dstId Talkgroup ID.
     * @returns bool True, if the announcement was sent; otherwise, false.
     */
    bool announceGroupAffiliation(uint32_t srcId, uint32_t dstId) override
    {
        m_announcedIds.push_back(srcId);
        return network::Network::announceGroupAffiliation(srcId, dstId);
    }

    /**
     * @brief Records a group affiliation removal announcement before sending it.
     * @param srcId Source radio ID.
     * @returns bool True, if the announcement was sent; otherwise, false.
     */
    bool announceGroupAffiliationRemoval(uint32_t srcId) override
    {
        m_announcedIds.push_back(srcId);
        return network::Network::announceGroupAffiliationRemoval(srcId);
    }

    /**
     * @brief Records a unit registration announcement before sending it.
     * @param srcId Source radio ID.
     * @param protocol Registering protocol.
     * @returns bool True, if the announcement was sent; otherwise, false.
     */
    bool announceUnitRegistration(uint32_t srcId, network::NET_SUBFUNC::ENUM protocol) override
    {
        m_announcedIds.push_back(srcId);
        m_unitRegProtocols.push_back(protocol);
        return network::Network::announceUnitRegistration(srcId, protocol);
    }

    /**
     * @brief Records a roaming SU's unit registration announcement by SUID before sending it.
     * @param suid Roaming SUID.
     * @returns bool True, if the announcement was sent; otherwise, false.
     */
    bool announceUnitRegistrationSUID(const network::roaming::SUID& suid) override
    {
        m_announcedSuids.push_back(suid);
        recordSuid(network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, suid, 0U);
        return network::Network::announceUnitRegistrationSUID(suid);
    }

    /**
     * @brief Captures a SUID unit deregistration announcement.
     * @param suid Announced SUID.
     * @returns bool True if roaming is negotiated.
     */
    bool announceUnitDeregistrationSUID(const network::roaming::SUID& suid) override
    {
        return recordSuid(network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID, suid, 0U);
    }

    /**
     * @brief Captures a SUID group affiliation announcement.
     * @param suid Announced SUID.
     * @param talkgroup Local talkgroup.
     * @returns bool True if roaming is negotiated.
     */
    bool announceGroupAffiliationSUID(const network::roaming::SUID& suid, uint32_t talkgroup) override
    {
        return recordSuid(network::NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID, suid, talkgroup);
    }

    /**
     * @brief Captures a bulk SUID registration announcement.
     * @param regs Announced SUIDs.
     * @returns bool True if roaming is negotiated.
     */
    bool announceUnitRegUpdateSUID(const std::vector<network::roaming::SUID>& regs) override
    {
        for (const network::roaming::SUID& suid : regs) {
            recordSuid(network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, suid, 0U);
        }
        return isP25RoamingActive();
    }

    /**
     * @brief Captures a bulk SUID affiliation announcement.
     * @param affs Announced SUIDs and talkgroups.
     * @returns bool True if roaming is negotiated.
     */
    bool announceAffiliationUpdateSUID(const std::vector<network::roaming::SuidAnnouncement>& affs) override
    {
        for (const network::roaming::SuidAnnouncement& aff : affs) {
            recordSuid(network::NET_SUBFUNC::ANNC_SUBFUNC_AFFILS_SUID, aff.suid, aff.talkgroup);
        }
        return isP25RoamingActive();
    }

    /**
     * @brief Records a unit de-registration announcement before sending it.
     * @param srcId Source radio ID.
     * @param protocol Deregistering protocol.
     * @returns bool True, if the announcement was sent; otherwise, false.
     */
    bool announceUnitDeregistration(uint32_t srcId, network::NET_SUBFUNC::ENUM protocol) override
    {
        m_announcedIds.push_back(srcId);
        m_unitDeregProtocols.push_back(protocol);
        return network::Network::announceUnitDeregistration(srcId, protocol);
    }

    /**
     * @brief Records a bulk group affiliation announcement before sending it.
     * @param affs Source radio ID to talkgroup ID affiliations.
     * @returns bool True, if the announcement was sent; otherwise, false.
     */
    bool announceAffiliationUpdate(const std::unordered_map<uint32_t, uint32_t> affs) override
    {
        ++m_bulkAnnounceCount;
        for (const auto& entry : affs) {
            m_announcedIds.push_back(entry.first);
        }
        return network::Network::announceAffiliationUpdate(affs);
    }

    /**
     * @brief Records a bulk unit registration announcement before sending it.
     * @param regs Registered radio IDs.
     * @returns bool True, if the announcement was sent; otherwise, false.
     */
    bool announceUnitRegUpdate(const std::vector<uint32_t> regs) override
    {
        ++m_bulkAnnounceCount;
        m_announcedIds.insert(m_announcedIds.end(), regs.begin(), regs.end());
        return network::Network::announceUnitRegUpdate(regs);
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
        ++m_voiceWriteCount;
        m_lastVoiceLC = control;
        m_lastVoiceControlByte = controlByte;
        return network::Network::writeP25LDU1(control, lsd, data, frameType, controlByte);
    }

    /**
     * @brief Records a P25 voice frame naming its talker in the talker SUID field before sending it.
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
        ++m_talkerWriteCount;
        m_lastTalkerDuid = duid;
        m_lastTalker = talker;
        m_lastVoiceLC = control;
        m_lastVoiceControlByte = controlByte;
        return network::Network::writeP25VoiceTalker(duid, control, lsd, data, frameType, controlByte, talker);
    }

    /**
     * @brief Records a P25 LDU2 write before sending it.
     * @param control Link control for the LDU2.
     * @param lsd Low speed data.
     * @param data Encoded LDU2 data.
     * @param controlByte Network control byte.
     * @returns bool True, if the frame was sent; otherwise, false.
     */
    bool writeP25LDU2(const p25::lc::LC& control, const p25::data::LowSpeedData& lsd, const uint8_t* data,
        uint8_t controlByte = 0U) override
    {
        ++m_voiceWriteCount;
        return network::Network::writeP25LDU2(control, lsd, data, controlByte);
    }

    /**
     * @brief Records a P25 PDU block write before sending it.
     * @param header PDU data header.
     * @param currentBlock Current block index.
     * @param data PDU block data.
     * @param len Length of PDU block data.
     * @param lastBlock Flag indicating the last block.
     * @returns bool True, if the block was sent; otherwise, false.
     */
    bool writeP25PDU(const p25::data::DataHeader& header, const uint8_t currentBlock, const uint8_t* data,
        const uint32_t len, bool lastBlock) override
    {
        ++m_pduWriteCount;
        return network::Network::writeP25PDU(header, currentBlock, data, len, lastBlock);
    }

    /** @brief Gets every radio ID carried by a unit registration or group affiliation announcement. */
    const std::vector<uint32_t>& announcedIds() const { return m_announcedIds; }

    /** @brief Gets the protocol carried by each unit registration announcement. */
    const std::vector<network::NET_SUBFUNC::ENUM>& unitRegProtocols() const { return m_unitRegProtocols; }

    /** @brief Gets the protocol carried by each unit deregistration announcement. */
    const std::vector<network::NET_SUBFUNC::ENUM>& unitDeregProtocols() const { return m_unitDeregProtocols; }

    /** @brief Gets the number of bulk (periodic) unit registration and affiliation announcements. */
    uint32_t bulkAnnounceCount() const { return m_bulkAnnounceCount; }

    /** @brief Gets the number of P25 LDU1/LDU2 writes. */
    uint32_t voiceWriteCount() const { return m_voiceWriteCount; }

    /** @brief Gets the link control of the last P25 LDU1 write. */
    const p25::lc::LC& lastVoiceLC() const { return m_lastVoiceLC; }

    /** @brief Gets the number of P25 voice frames written with the talker SUID field. */
    uint32_t talkerWriteCount() const { return m_talkerWriteCount; }

    /** @brief Gets the DUID of the last P25 voice frame written with the talker SUID field. */
    p25::defines::DUID::E lastTalkerDuid() const { return m_lastTalkerDuid; }

    /** @brief Gets the talker of the last P25 voice frame written with the talker SUID field. */
    const network::roaming::SUID& lastTalker() const { return m_lastTalker; }

    /** @brief Gets the network control byte of the last P25 LDU1 write. */
    uint8_t lastVoiceControlByte() const { return m_lastVoiceControlByte; }

    /**
     * @brief Tests whether the master link accepts a P25 message, as BaseNetwork::writeMaster() decides it.
     * @param message P25 message (at least the 24 byte header).
     * @returns bool True, if the message would be sent to the master; otherwise, false.
     */
    bool masterAcceptsP25Message(const std::vector<uint8_t>& message) const
    {
        return masterAcceptsP25Roaming(network::BaseNetwork::p25RoamingContent({ network::NET_FUNC::PROTOCOL,
            network::NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, message.data(), (uint32_t)message.size()));
    }

    /**
     * @brief Tests whether the master link accepts a ROAMING message, as BaseNetwork::writeMaster() decides it.
     * @param subFunc ROAMING sub-function.
     * @param message Encoded message.
     * @returns bool True, if the message would be sent to the master; otherwise, false.
     */
    bool masterAcceptsRoamingMessage(uint8_t subFunc, const std::vector<uint8_t>& message) const
    {
        return masterAcceptsP25Roaming(network::BaseNetwork::p25RoamingContent({ network::NET_FUNC::ROAMING,
            (network::NET_SUBFUNC::ENUM)subFunc }, message.data(), (uint32_t)message.size()));
    }

    /**
     * @brief Sets the P25 roaming capability bit of the master's RPTC ACK.
     * @param capable True for a current FNE, false for an older one.
     */
    void setMasterP25CapableForTest(bool capable) { m_masterP25Capable = capable; }
    /**
     * @brief Sets the talker SUID field bit of the master's RPTC ACK.
     * @param talkerSuid True for an FNE that carries the talker SUID field.
     */
    void setMasterP25TalkerSuidForTest(bool talkerSuid) { m_masterP25TalkerSuid = talkerSuid; }

    /**
     * @brief Records a P25 TDU write before sending it.
     * @param control Link control for the TDU.
     * @param lsd Low speed data.
     * @param controlByte Network control byte.
     * @returns bool True, if the frame was sent; otherwise, false.
     */
    bool writeP25TDU(const p25::lc::LC& control, const p25::data::LowSpeedData& lsd, const uint8_t controlByte = 0U) override
    {
        ++m_tduWriteCount;
        m_lastTDULC = control;
        m_lastTDUControlByte = controlByte;
        return network::Network::writeP25TDU(control, lsd, controlByte);
    }

    /** @brief Gets the number of P25 TDU writes. */
    uint32_t tduWriteCount() const { return m_tduWriteCount; }

    /** @brief Gets the link control from the last P25 TDU write. */
    const p25::lc::LC& lastTDULC() const { return m_lastTDULC; }

    /** @brief Gets the network control byte from the last P25 TDU write. */
    uint8_t lastTDUControlByte() const { return m_lastTDUControlByte; }

    /**
     * @brief Records a P25 TDULC write before sending it.
     * @param control Link control for the TDULC message header.
     * @param data Encoded TDULC data.
     * @param controlByte Network control byte.
     * @returns bool True, if the frame was sent; otherwise, false.
     */
    bool writeP25TDULC(const p25::lc::LC& control, const uint8_t* data, const uint8_t controlByte = 0U) override
    {
        ++m_tdulcWriteCount;
        m_lastTDULCWriteLC = control;
        m_lastTDULCControlByte = controlByte;
        return network::Network::writeP25TDULC(control, data, controlByte);
    }

    /** @brief Gets the number of P25 TDULC writes. */
    uint32_t tdulcWriteCount() const { return m_tdulcWriteCount; }

    /** @brief Gets the message header link control from the last P25 TDULC write. */
    const p25::lc::LC& lastTDULCWriteLC() const { return m_lastTDULCWriteLC; }

    /** @brief Gets the network control byte from the last P25 TDULC write. */
    uint8_t lastTDULCControlByte() const { return m_lastTDULCControlByte; }

    /**
     * @brief Builds the network message a TDULC write produces and returns its 24-byte header.
     * @param control Link control for the TDULC message header.
     * @param controlByte Network control byte.
     * @returns std::vector<uint8_t> Message header octets.
     */
    std::vector<uint8_t> tdulcHeader(const p25::lc::LC& control, uint8_t controlByte)
    {
        uint8_t data[p25::defines::P25_TDULC_FRAME_LENGTH_BYTES] = { 0U };
        uint32_t length = 0U;
        UInt8Array message = createP25_TDULCMessage(length, control, data, controlByte);
        REQUIRE(message != nullptr);
        REQUIRE(length >= 24U);
        return std::vector<uint8_t>(message.get(), message.get() + 24U);
    }

    /**
     * @brief Records a grant release before sending it.
     * @param mode Digital mode owning the grant.
     * @param srcId Source radio ID.
     * @param dstId Destination ID.
     * @param slot Slot number.
     * @param unitToUnit Flag indicating an individual-call grant.
     * @param failed Flag indicating local RF grant commit failed.
     * @param srcNetId Home WACN ID of a source named by its home identity.
     * @param srcSysId Home System ID of a source named by its home identity.
     * @returns bool True if the release was sent; otherwise, false.
     */
    bool writeGrantRelease(const uint8_t mode, const uint32_t srcId, const uint32_t dstId, const uint8_t slot,
        const bool unitToUnit, const bool failed = false, const uint32_t srcNetId = 0U, const uint32_t srcSysId = 0U) override
    {
        GrantReleaseWrite write;
        write.srcId = srcId;
        write.dstId = dstId;
        write.unitToUnit = unitToUnit;
        write.netId = srcNetId;
        write.sysId = srcSysId;
        m_grantReleases.push_back(write);
        return network::Network::writeGrantRelease(mode, srcId, dstId, slot, unitToUnit, failed, srcNetId, srcSysId);
    }

    /** @brief Gets every grant release in order. */
    const std::vector<GrantReleaseWrite>& grantReleases() const { return m_grantReleases; }

    /**
     * @brief Builds the network message an LDU1 write produces and returns its 24-byte header.
     * @param control Link control for the LDU1.
     * @param controlByte Network control byte.
     * @returns std::vector<uint8_t> Message header octets.
     */
    std::vector<uint8_t> ldu1Header(const p25::lc::LC& control, uint8_t controlByte)
    {
        p25::data::LowSpeedData lsd;
        uint32_t length = 0U;
        UInt8Array message = createP25_LDU1Message(length, control, lsd, CAL_P25_LDU1_1K,
            p25::defines::FrameType::DATA_UNIT, controlByte);
        REQUIRE(message != nullptr);
        REQUIRE(length >= 24U);
        return std::vector<uint8_t>(message.get(), message.get() + 24U);
    }

    /** @brief Gets the number of P25 PDU block writes. */
    uint32_t pduWriteCount() const { return m_pduWriteCount; }

    /**
     * @brief Marks P25 roaming as negotiated with the master.
     * @param masterNetId Master WACN ID.
     * @param masterSysId Master System ID.
     */
    void activateRoamingForTest(uint32_t masterNetId, uint32_t masterSysId)
    {
        m_p25RoamingActive = true;
        m_masterP25NetId = masterNetId;
        m_masterP25SysId = masterSysId;
    }

    /** @brief Marks the master link as no longer roaming capable. */
    void deactivateRoamingForTest() { m_p25RoamingActive = false; }

    /** @brief Marks unit call control as confirmed by the master. */
    void activateUnitCallForTest() { m_masterP25UnitCall = true; }

    /** @brief Marks the master as assigning this site's roaming WUIDs for the whole system. */
    void activateSystemWuidForTest() { m_masterP25SystemWuid = true; }

    /** @brief Marks the confirmed group call procedures as confirmed by the master. */
    void activateConfirmedGroupForTest() { m_masterP25ConfirmedGroup = true; }

    /**
     * @brief Sets the ROAMING protocol version the master negotiated, without the limit login puts on it.
     * @param version ROAMING protocol version.
     */
    void setMasterP25VersionForTest(uint8_t version) { m_masterP25Version = version; }

    /**
     * @brief Gets whether this peer offers unit call control with its roaming offer.
     * @returns bool True if unit call control is offered; otherwise, false.
     */
    bool offersUnitCall() const { return m_p25RoamingUnitCall; }

    /**
     * @brief Delivers a ROAMING message as if received from the master.
     * @param subFunc ROAMING sub-function.
     * @param data Encoded message.
     */
    void injectRoamingForTest(uint8_t subFunc, const std::vector<uint8_t>& data)
    {
        if (m_p25RoamingCallback != nullptr) {
            m_p25RoamingCallback(subFunc, data.data(), (uint32_t)data.size());
        }
    }

    /**
     * @brief Captures ROAMING writes instead of sending them.
     * @param subFunc ROAMING sub-function.
     * @param data Encoded message.
     * @param length Message length.
     * @returns bool True if roaming is negotiated; otherwise, false.
     */
    bool writeRoaming(network::NET_SUBFUNC::ENUM subFunc, const uint8_t* data, uint32_t length) override
    {
        if (!isP25RoamingActive()) {
            return false;
        }

        RoamingWrite write;
        write.subFunc = subFunc;
        write.data.assign(data, data + length);

        // the concurrency tests write from the RF thread and the main loop at once
        std::lock_guard<std::mutex> lock(m_roamingWritesMutex);
        m_roamingWrites.push_back(write);
        return true;
    }

    /** @brief Gets the captured ROAMING writes. */
    const std::vector<RoamingWrite>& roamingWrites() const { return m_roamingWrites; }

    /** @brief Gets every SUID carried by a unit registration announcement by SUID. */
    const std::vector<network::roaming::SUID>& announcedSuids() const { return m_announcedSuids; }

    /** @brief Gets the captured SUID announcement entries. */
    const std::vector<SuidAnnouncementWrite>& suidAnnouncements() const { return m_suidAnnouncements; }

    /**
     * @brief Gets whether a P25 ROAMING message callback is installed.
     * @returns bool True if a callback is installed; otherwise, false.
     */
    bool hasP25RoamingCallback() const { return m_p25RoamingCallback != nullptr; }

private:
    uint32_t m_resetP25Count;
    uint8_t m_lastTSDUControlByte;
    uint8_t m_lastTSDULCO;
    uint32_t m_tsduWriteCount;
    std::vector<uint32_t> m_announcedIds;
    std::vector<network::NET_SUBFUNC::ENUM> m_unitRegProtocols;
    std::vector<network::NET_SUBFUNC::ENUM> m_unitDeregProtocols;
    uint32_t m_bulkAnnounceCount;
    p25::lc::LC m_lastTSDULC;
    uint32_t m_lastTSDUBlockSrcId;
    uint32_t m_voiceWriteCount;
    p25::lc::LC m_lastVoiceLC;
    uint8_t m_lastVoiceControlByte;
    uint32_t m_talkerWriteCount;
    p25::defines::DUID::E m_lastTalkerDuid;
    network::roaming::SUID m_lastTalker;
    uint32_t m_tduWriteCount;
    p25::lc::LC m_lastTDULC;
    uint8_t m_lastTDUControlByte;
    uint32_t m_tdulcWriteCount;
    p25::lc::LC m_lastTDULCWriteLC;
    uint8_t m_lastTDULCControlByte;
    std::vector<GrantReleaseWrite> m_grantReleases;
    uint32_t m_pduWriteCount;
    std::vector<RoamingWrite> m_roamingWrites;
    std::mutex m_roamingWritesMutex;
    std::vector<network::roaming::SUID> m_announcedSuids;
    std::vector<SuidAnnouncementWrite> m_suidAnnouncements;
    std::vector<TSDUWrite> m_tsduWrites;

    /**
     * @brief Records one SUID announcement entry when roaming is negotiated.
     * @param subFunc Announcement sub-function.
     * @param suid Announced SUID.
     * @param talkgroup Local talkgroup.
     * @returns bool True if recorded.
     */
    bool recordSuid(uint8_t subFunc, const network::roaming::SUID& suid, uint32_t talkgroup)
    {
        if (!isP25RoamingActive()) {
            return false;
        }

        SuidAnnouncementWrite write;
        write.subFunc = subFunc;
        write.suid = suid;
        write.talkgroup = talkgroup;
        m_suidAnnouncements.push_back(write);
        return true;
    }
};

// ---------------------------------------------------------------------------
//  Class Declaration
// ---------------------------------------------------------------------------

/**
 * @brief Harness class for testing P25 host control functionality.
 */
class P25HostHarness {
public:
    /**
     * @brief Initializes a new instance of the P25HostHarness class.
     * @param authoritative Indicates whether the host is authoritative.
     */
    explicit P25HostHarness(bool authoritative = true, bool withNetwork = false, uint16_t networkLocalPort = 0U, uint32_t networkPeerId = 1U,
        bool disallowUnitToUnit = false, bool tgAcl = false, bool duplex = false, bool ridAcl = false) :
        m_rpc("127.0.0.1", 1U, 0U, "test", false),
        m_modem(new P25TestModemPort(), false, false, false, false, false, false,
            0U, 0U, 0U, 1024U, 4096U, 1024U, true, true, false, false, false, false),
        m_chLookup(),
        m_ridLookup("", 0U, ridAcl, false),
        m_ridAliasLookup("", 0U, false),
        m_tidLookup("", 0U, tgAcl, false),
        m_idenLookup("", 0U),
        m_rssiMapper(),
        m_network(withNetwork ? new P25TestNetwork(networkLocalPort, networkPeerId, disallowUnitToUnit) : nullptr),
        m_control(nullptr)
    {
        g_RPC = &m_rpc;
        m_modem.setModeParams(false, true, false);
        m_ridAliasLookup.clear();

        m_control = new p25::Control(authoritative, 0x293U, 1U, 4096U, &m_modem, m_network,
            5U, 2U, duplex, &m_chLookup, &m_ridLookup, &m_ridAliasLookup, &m_tidLookup, &m_idenLookup,
            &m_rssiMapper, false, false, false, true, true);
    }
    /**
     * @brief Finalizes an instance of the P25HostHarness class.
     */
    ~P25HostHarness()
    {
        delete m_control;
        delete m_network;
        g_RPC = nullptr;
    }

    P25TestNetwork* network() const
    {
        return m_network;
    }

    /**
     * @brief Starts a network voice call with the specified source and destination IDs.
     * @param srcId The source ID for the network voice call.
     * @param dstId The destination ID for the network voice call.
     */
    void startNetworkVoiceCall(uint32_t srcId = 1001U, uint32_t dstId = 2001U)
    {
        p25::lc::LC control;
        control.setLCO(p25::defines::LCO::GROUP);
        control.setMFId(p25::defines::MFG_STANDARD);
        control.setSrcId(srcId);
        control.setDstId(dstId);

        p25::data::LowSpeedData lsd;

        HostTestHooks::p25StartNetCall(*m_control, control, lsd);
    }

public:
    network::NetRPC m_rpc;
    modem::Modem m_modem;
    lookups::ChannelLookup m_chLookup;
    lookups::RadioIdLookup m_ridLookup;
    lookups::RadioAliasLookup m_ridAliasLookup;
    lookups::TalkgroupRulesLookup m_tidLookup;
    lookups::IdenTableLookup m_idenLookup;
    lookups::RSSIInterpolator m_rssiMapper;
    P25TestNetwork* m_network;
    p25::Control* m_control;
};

TEST_CASE("P25 Harris radio aliases preserve scheduled link control", "[p25][host][radio-alias][harris]")
{
    P25HostHarness harness(true, false, 0U, 1U, false, false, true);
    harness.m_ridAliasLookup.addEntry(1001U, "TEST RADIO");
    HostTestHooks::p25ConfigureRadioAlias(*harness.m_control, true, false);

    uint8_t phase = 0U;
    p25::lc::LC control;
    control.setMFId(p25::defines::MFG_STANDARD);
    control.setSrcId(1001U);
    control.setDstId(2001U);

    SECTION("timed replacement LCOs take precedence") {
        control.setLCO(p25::defines::LCO::RFSS_STS_BCAST);
        CHECK_FALSE(HostTestHooks::p25ApplyRadioAlias(*harness.m_control, control, phase));
        CHECK(control.getLCO() == p25::defines::LCO::RFSS_STS_BCAST);
        CHECK(phase == 0U);

        control.setLCO(p25::defines::LCO::GROUP_UPDT);
        CHECK_FALSE(HostTestHooks::p25ApplyRadioAlias(*harness.m_control, control, phase));
        CHECK(control.getLCO() == p25::defines::LCO::GROUP_UPDT);
        CHECK(phase == 0U);
    }

    SECTION("explicit source signaling takes precedence") {
        control.setLCO(p25::defines::LCO::GROUP);
        control.setExplicitId(true);
        CHECK_FALSE(HostTestHooks::p25ApplyRadioAlias(*harness.m_control, control, phase));
        CHECK(control.getLCO() == p25::defines::LCO::GROUP);
        CHECK(phase == 0U);

        control.setExplicitId(false);
        control.setLCO(p25::defines::LCO::PRIVATE_EXT);
        CHECK_FALSE(HostTestHooks::p25ApplyRadioAlias(*harness.m_control, control, phase));
        CHECK(control.getLCO() == p25::defines::LCO::PRIVATE_EXT);
        CHECK(phase == 0U);
    }
}

TEST_CASE("P25 Harris radio aliases follow the four-part conveyance cadence", "[p25][host][radio-alias][harris]")
{
    P25HostHarness harness;
    harness.m_ridAliasLookup.addEntry(1001U, "TEST RADIO");
    HostTestHooks::p25ConfigureRadioAlias(*harness.m_control, true, false);

    uint8_t phase = 0U;
    const uint8_t expected[] = {
        p25::defines::LCO::HARRIS_USER_ALIAS_A_ODD,
        p25::defines::LCO::HARRIS_USER_ALIAS_B_ODD,
        p25::defines::LCO::HARRIS_USER_ALIAS_A_EVEN,
        p25::defines::LCO::HARRIS_USER_ALIAS_B_EVEN
    };

    for (uint8_t i = 0U; i < sizeof(expected); ++i) {
        p25::lc::LC control;
        control.setLCO(p25::defines::LCO::GROUP);
        control.setMFId(p25::defines::MFG_STANDARD);
        control.setSrcId(1001U);
        control.setDstId(2001U);

        const bool applied = HostTestHooks::p25ApplyRadioAlias(*harness.m_control, control, phase);
        CHECK(applied);
        CHECK(control.getLCO() == expected[i]);
        CHECK(control.getMFId() == p25::defines::MFG_HARRIS);
        CHECK(control.getUserAlias() == "TEST RADIO");
    }
    CHECK(phase == 0U);
}

TEST_CASE("P25 missing radio aliases leave voice link control unchanged", "[p25][host][radio-alias]")
{
    P25HostHarness harness;
    HostTestHooks::p25ConfigureRadioAlias(*harness.m_control, true, false);

    uint8_t phase = 0U;
    p25::lc::LC control;
    control.setLCO(p25::defines::LCO::GROUP);
    control.setMFId(p25::defines::MFG_STANDARD);
    control.setSrcId(1001U);
    control.setDstId(2001U);

    CHECK_FALSE(HostTestHooks::p25ApplyRadioAlias(*harness.m_control, control, phase));
    CHECK(control.getLCO() == p25::defines::LCO::GROUP);
    CHECK(control.getMFId() == p25::defines::MFG_STANDARD);
    CHECK(phase == 0U);
}

TEST_CASE("P25 Motorola radio aliases queue captured TDULCs in order", "[p25][host][radio-alias][motorola]")
{
    P25HostHarness harness(true, false, 0U, 1U, false, false, true);
    harness.m_ridAliasLookup.addEntry(0xE67852U, "NYSP-1D82UHFM");
    HostTestHooks::p25ConfigureRadioAlias(*harness.m_control, true, true);

    p25::lc::LC control;
    control.setLCO(p25::defines::LCO::GROUP);
    control.setMFId(p25::defines::MFG_STANDARD);
    control.setSrcId(0xE67852U);
    control.setDstId(0x1BBDU);

    const std::vector<std::vector<uint8_t>> expected = p25::lc::MotTalkerAlias::encode(
        p25::lc::LC::getSiteData().netId(), p25::lc::LC::getSiteData().sysId(),
        control.getSrcId(), (uint16_t)control.getDstId(), "NYSP-1D82UHFM", 0U);
    HostTestHooks::p25WriteMotorolaAlias(*harness.m_control, control);

    for (const std::vector<uint8_t>& word : expected) {
        uint8_t frame[p25::defines::P25_TDULC_FRAME_LENGTH_BYTES + 2U] = { 0U };
        REQUIRE(harness.m_control->getFrame(frame) == sizeof(frame));

        p25::lc::tdulc::LC_TDULC_RAW raw;
        REQUIRE(raw.decode(frame + 2U));
        REQUIRE(raw.getDecodedRaw() != nullptr);
        CHECK(::memcmp(raw.getDecodedRaw(), word.data(), word.size()) == 0);
    }

    uint8_t extra[p25::defines::P25_TDULC_FRAME_LENGTH_BYTES + 2U] = { 0U };
    CHECK(harness.m_control->getFrame(extra) == 0U);
}

/**
 * @brief Prepares a trunking harness on WACN $BB800 / System $001 with a roaming pool.
 * @param harness Harness to configure.
 * @param allow Flag indicating whether roaming is allowed.
 * @param sysIds Permitted home System IDs.
 * @param wuidEnd Last WUID of the pool (first is 9000000).
 * @param allowUnverified Admit roamers with REG_FAIL when no home system can be reached (roamingAllowUnverified).
 */
static void prepareRoaming(P25HostHarness& harness, bool allow, const std::vector<uint32_t>& sysIds, uint32_t wuidEnd = 9000010U,
    bool allowUnverified = true)
{
    HostTestHooks::p25SetSiteData(*harness.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
    REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, allow, sysIds, 9000000U, wuidEnd));
    HostTestHooks::p25SetRoamingAllowUnverified(*harness.m_control, allowUnverified);
}

TEST_CASE("P25 group call termination addresses all subscriber units",
    "[p25][host][control][tdulc][call-termination]")
{
    P25HostHarness harness(true, false, 0U, 1U, false, false, true);

    HostTestHooks::p25WriteRFChannelRelease(*harness.m_control, true, 1001U, 2001U);

    uint8_t frame[p25::defines::P25_TDULC_FRAME_LENGTH_BYTES + 2U] = { 0U };
    REQUIRE(harness.m_control->getFrame(frame) == sizeof(frame));
    std::unique_ptr<p25::lc::TDULC> tdulc = p25::lc::tdulc::TDULCFactory::createTDULC(frame + 2U);
    REQUIRE(tdulc != nullptr);
    CHECK(tdulc->getLCO() == p25::defines::LCO::CALL_TERM);
    CHECK(tdulc->getDstId() == p25::defines::WUID_ALL);
}

TEST_CASE("P25 private call termination retains its selected individual target",
    "[p25][host][control][tdulc][call-termination]")
{
    P25HostHarness harness(true, false, 0U, 1U, false, false, true);
    const uint32_t selectedTarget = 2001U;

    HostTestHooks::p25WriteRFChannelRelease(*harness.m_control, false, 1001U, selectedTarget);

    uint8_t frame[p25::defines::P25_TDULC_FRAME_LENGTH_BYTES + 2U] = { 0U };
    REQUIRE(harness.m_control->getFrame(frame) == sizeof(frame));
    std::unique_ptr<p25::lc::TDULC> tdulc = p25::lc::tdulc::TDULCFactory::createTDULC(frame + 2U);
    REQUIRE(tdulc != nullptr);
    CHECK(tdulc->getLCO() == p25::defines::LCO::CALL_TERM);
    CHECK(tdulc->getDstId() == selectedTarget);
}

TEST_CASE("P25 deny responses retain outbound direction when mirrored to the network", "[p25][host][control][deny][direction]")
{
    P25HostHarness harness(true, true);

    HostTestHooks::p25WriteDenyResponse(*harness.m_control, 1001U, 2001U);

    REQUIRE(harness.network()->tsduWriteCount() == 1U);
    REQUIRE(harness.network()->lastTSDULCO() == p25::defines::TSBKO::OSP_DENY_RSP);
    REQUIRE((harness.network()->lastTSDUControlByte() & network::NET_CTRL_ISP) == 0U);
}

TEST_CASE("P25 radio-check responses are forwarded to the FNE as inbound TSDUs",
    "[p25][host][control][subscriber-operations][direction]")
{
    P25HostHarness harness(true, true);
    HostTestHooks::p25ConfigureU2U(*harness.m_control, false);
    harness.m_ridLookup.addEntry(123456U, true, "radio-check responder");
    p25::lc::tsbk::IOSP_EXT_FNCT response;
    response.setExtendedFunction(p25::defines::ExtendedFunctions::CHECK_ACK);
    response.setSrcId(p25::defines::WUID_FNE);
    response.setDstId(123456U);

    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES] = { 0U };
    response.encode(raw, true, true);

    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK(harness.network()->tsduWriteCount() == 1U);
    CHECK(harness.network()->lastTSDULCO() == p25::defines::TSBKO::IOSP_EXT_FNCT);
    CHECK((harness.network()->lastTSDUControlByte() & network::NET_CTRL_ISP) != 0U);
}

TEST_CASE("P25 dedicated control channels silently discard network voice unless voice on control is enabled",
    "[p25][host][control][dedicated][network-voice]")
{
    P25HostHarness harness(false, true);
    harness.network()->activateForTest();
    HostTestHooks::p25ConfigureRFGrantSteering(*harness.m_control, true, true);

    REQUIRE(HostTestHooks::p25CheckNetworkVoiceAdmission(*harness.m_control, 1001U, 2001U));

    HostTestHooks::p25SetVoiceOnControl(*harness.m_control, true);
    harness.m_control->permittedTG(2001U);
    REQUIRE_FALSE(HostTestHooks::p25CheckNetworkVoiceAdmission(*harness.m_control, 1001U, 2001U));
}

TEST_CASE("P25 blocks inbound and outbound unit-to-unit network voice", "[p25][host][network][u2u][u2u-block]")
{
    P25HostHarness harness(true, true, 0U, 1U, true);
    harness.network()->activateForTest();

    HostTestHooks::p25WriteRFVoiceToNetwork(*harness.m_control, 1001U, 2001U, false);
    REQUIRE(harness.network()->outboundSequence() == 0U);

    p25::lc::LC privateCall;
    privateCall.setLCO(p25::defines::LCO::PRIVATE);
    privateCall.setSrcId(1001U);
    privateCall.setDstId(2001U);
    harness.network()->queueVoice(privateCall, p25::defines::DUID::LDU1);
    HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);

    harness.network()->queueVoice(privateCall, p25::defines::DUID::LDU2);
    HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
}

TEST_CASE("P25 active talkgroup updates preserve the working TGID", "[p25][active_tg]")
{
    P25HostHarness harness;
    const uint32_t workingDstId = 2001U;
    uint8_t index = 0U;
    uint32_t dstIdB = 0U;
    bool hasDstIdB = false;

    const std::vector<uint32_t> activeTG = { workingDstId, 2002U, 2003U, 2004U, 2005U };
    REQUIRE(HostTestHooks::p25NextActiveTalkgroups(*harness.m_control, activeTG, index,
        workingDstId, dstIdB, hasDstIdB));
    REQUIRE(hasDstIdB);
    REQUIRE(dstIdB == 2002U);
    REQUIRE(dstIdB != workingDstId);

    REQUIRE(HostTestHooks::p25NextActiveTalkgroups(*harness.m_control, activeTG, index,
        workingDstId, dstIdB, hasDstIdB));
    REQUIRE(hasDstIdB);
    REQUIRE(dstIdB == 2003U);
    REQUIRE(dstIdB != workingDstId);

    REQUIRE(HostTestHooks::p25NextActiveTalkgroups(*harness.m_control, activeTG, index,
        workingDstId, dstIdB, hasDstIdB));
    REQUIRE(hasDstIdB);
    REQUIRE(dstIdB == 2004U);
    REQUIRE(dstIdB != workingDstId);

    REQUIRE(HostTestHooks::p25NextActiveTalkgroups(*harness.m_control, activeTG, index,
        workingDstId, dstIdB, hasDstIdB));
    REQUIRE(hasDstIdB);
    REQUIRE(dstIdB == 2005U);
    REQUIRE(dstIdB != workingDstId);

    const std::vector<uint32_t> onlyWorkingTG = { workingDstId, workingDstId };
    REQUIRE(HostTestHooks::p25NextActiveTalkgroups(*harness.m_control, onlyWorkingTG, index,
        workingDstId, dstIdB, hasDstIdB));
    REQUIRE_FALSE(hasDstIdB);
    REQUIRE(dstIdB == 0U);
}

TEST_CASE("P25 enhanced conventional RF grants steer without replacing RF ownership", "[p25][host][control][grant-steering]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureRFGrantSteering(*harness.m_control, true, false);

    harness.m_control->grantTG(1001U, 2001U, true);
    REQUIRE(HostTestHooks::p25IsGranted(*harness.m_control, 2001U));
    REQUIRE(HostTestHooks::p25RFLastDstId(*harness.m_control) == 2001U);
    REQUIRE(HostTestHooks::p25RFTGHang(*harness.m_control).isRunning());

    harness.m_control->grantTG(1002U, 2002U, true);
    REQUIRE(HostTestHooks::p25IsGranted(*harness.m_control, 2001U));
    REQUIRE_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, 2002U));
    REQUIRE(HostTestHooks::p25RFLastDstId(*harness.m_control) == 2001U);
}

TEST_CASE("P25 enhanced conventional RF grant preempts a different network grant", "[p25][host][control][grant-steering]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureRFGrantSteering(*harness.m_control, true, false);
    REQUIRE(HostTestHooks::p25SeedGrant(*harness.m_control, 1001U, 2001U, true));
    HostTestHooks::p25SetNetState(*harness.m_control, RS_NET_AUDIO, 1001U, 2001U);

    harness.m_control->grantTG(1002U, 2002U, true);
    REQUIRE_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, 2001U));
    REQUIRE(HostTestHooks::p25IsGranted(*harness.m_control, 2002U));
    REQUIRE(HostTestHooks::p25RFLastDstId(*harness.m_control) == 2002U);
    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
}

TEST_CASE("P25 RF grant steering overrides hang only on non-dedicated control", "[p25][host][control][grant-steering]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureRFGrantSteering(*harness.m_control, true, false);

    harness.m_control->grantTG(1001U, 2001U, true);
    REQUIRE(HostTestHooks::p25ReleaseGrant(*harness.m_control, 2001U));
    harness.m_control->grantTG(1002U, 2002U, true);
    REQUIRE(HostTestHooks::p25IsGranted(*harness.m_control, 2002U));
    REQUIRE(HostTestHooks::p25RFLastDstId(*harness.m_control) == 2002U);

    REQUIRE(HostTestHooks::p25ReleaseGrant(*harness.m_control, 2002U));
    HostTestHooks::p25ConfigureRFGrantSteering(*harness.m_control, true, true);
    harness.m_control->grantTG(1003U, 2003U, true);
    REQUIRE(HostTestHooks::p25IsGranted(*harness.m_control, 2003U));
    REQUIRE(HostTestHooks::p25RFLastDstId(*harness.m_control) == 2002U);
}

TEST_CASE("P25 disabled RF grant steering preserves conventional hang ownership", "[p25][host][control][grant-steering]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureRFGrantSteering(*harness.m_control, true, false);

    harness.m_control->grantTG(1001U, 2001U, true);
    REQUIRE(HostTestHooks::p25ReleaseGrant(*harness.m_control, 2001U));
    HostTestHooks::p25ConfigureRFGrantSteering(*harness.m_control, false, false);

    harness.m_control->grantTG(1002U, 2002U, true);
    REQUIRE_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, 2002U));
    REQUIRE(HostTestHooks::p25RFLastDstId(*harness.m_control) == 2001U);
    REQUIRE(HostTestHooks::p25RFTGHang(*harness.m_control).isRunning());
}

TEST_CASE("P25 enhanced conventional RF grant cannot replace matching network ownership", "[p25][host][control][grant-steering]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureRFGrantSteering(*harness.m_control, true, false);
    REQUIRE(HostTestHooks::p25SeedGrant(*harness.m_control, 1001U, 2001U, true));

    harness.m_control->grantTG(1002U, 2001U, true);
    REQUIRE(HostTestHooks::p25IsGranted(*harness.m_control, 2001U));
    REQUIRE(HostTestHooks::p25RFLastDstId(*harness.m_control) == 0U);
}

TEST_CASE("P25 enhanced conventional RF grant permits only the owning source to retry", "[p25][host][control][grant-steering]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureRFGrantSteering(*harness.m_control, true, false);

    harness.m_control->grantTG(1001U, 2001U, true);
    REQUIRE(HostTestHooks::p25IsGranted(*harness.m_control, 2001U));

    harness.m_control->grantTG(1001U, 2001U, true);
    REQUIRE(HostTestHooks::p25IsGranted(*harness.m_control, 2001U));
    REQUIRE(HostTestHooks::p25RFLastDstId(*harness.m_control) == 2001U);

    harness.m_control->grantTG(1002U, 2001U, true);
    REQUIRE(HostTestHooks::p25IsGranted(*harness.m_control, 2001U));
    REQUIRE(HostTestHooks::p25RFLastDstId(*harness.m_control) == 2001U);
}

TEST_CASE("P25 unit-to-unit grant admits either participant as first talker",
    "[p25][host][control][u2u]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;
    const uint32_t callingUnit = 5519008U;
    const uint32_t calledUnit = 5519007U;

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    REQUIRE(HostTestHooks::p25SeedU2UGrant(*harness.m_control, callingUnit, calledUnit));

    // TIA-102.AABD permits either party to be the first talker after the
    // availability-check procedure. Voice admission therefore must recognize
    // the same private call when its direction is reversed.
    CHECK(HostTestHooks::p25IsGranted(*harness.m_control, calledUnit));
    CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, callingUnit));
    CHECK(HostTestHooks::p25IsU2UGranted(*harness.m_control, callingUnit, calledUnit));
    CHECK(HostTestHooks::p25IsU2UGranted(*harness.m_control, calledUnit, callingUnit));

    // A VC terminator ends one talkspurt, not the message-trunked private call.
    HostTestHooks::p25VoiceChannelReleaseGrant(*harness.m_control, callingUnit);
    CHECK(HostTestHooks::p25IsU2UGranted(*harness.m_control, callingUnit, calledUnit));

    REQUIRE(HostTestHooks::p25ReleaseGrant(*harness.m_control, callingUnit));
    CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, callingUnit, calledUnit));
}

TEST_CASE("P25 non-authoritative unit-to-unit permit admits either participant direction",
    "[p25][host][control][u2u][permit]")
{
    P25HostHarness harness(false);
    const uint32_t caller = 5519007U;
    const uint32_t called = 5519001U;

    harness.m_control->permittedTG(called, false, false, caller, true);

    CHECK(harness.m_control->isPermitted(caller, called, false));
    CHECK(harness.m_control->isPermitted(called, caller, false));
    CHECK_FALSE(harness.m_control->isPermitted(caller, 5519002U, false));
    CHECK_FALSE(harness.m_control->isPermitted(caller, called, true));

    harness.m_control->permittedTG(0U);
    CHECK_FALSE(harness.m_control->isPermitted(caller, called, false));
}

TEST_CASE("P25 non-authoritative voice channel airs network voice of its permitted unit-to-unit call",
    "[p25][host][control][u2u][permit][network-voice]")
{
    const uint32_t caller = 5519007U;
    const uint32_t called = 5519001U;

    P25HostHarness harness(false, true);
    harness.network()->activateForTest();

    // queues one network superframe as the FNE relays it
    auto queueCall = [&](uint8_t lco, uint32_t srcId, uint32_t dstId, uint8_t controlByte) {
        p25::lc::LC control;
        control.setLCO(lco);
        control.setMFId(p25::defines::MFG_STANDARD);
        control.setSrcId(srcId);
        control.setDstId(dstId);
        harness.network()->queueVoice(control, p25::defines::DUID::LDU1, controlByte);
        HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        harness.network()->queueVoice(control, p25::defines::DUID::LDU2, controlByte);
        HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
    };

    SECTION("Permitted_Pair_Is_Aired") {
        harness.m_control->permittedTG(called, false, false, caller, true);
        queueCall(p25::defines::LCO::PRIVATE, caller, called, network::NET_CTRL_U2U);
        CHECK(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    }

    SECTION("Answering_Party_Is_Aired") {
        harness.m_control->permittedTG(called, false, false, caller, true);
        queueCall(p25::defines::LCO::PRIVATE, called, caller, network::NET_CTRL_U2U);
        CHECK(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    }

    SECTION("Pair_Not_Permitted_Is_Rejected") {
        harness.m_control->permittedTG(called, false, false, caller, true);
        queueCall(p25::defines::LCO::PRIVATE, caller, 5519002U, network::NET_CTRL_U2U);
        CHECK(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    }

    SECTION("Group_Call_Is_Unchanged") {
        harness.m_control->permittedTG(2001U);
        queueCall(p25::defines::LCO::GROUP, caller, 2001U, 0U);
        CHECK(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    }

    SECTION("Group_Call_Is_Rejected_On_A_Unit_To_Unit_Permit") {
        harness.m_control->permittedTG(called, false, false, caller, true);
        queueCall(p25::defines::LCO::GROUP, caller, called, 0U);
        CHECK(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    }
}

TEST_CASE("P25 voice-channel release still releases group grants immediately",
    "[p25][host][control][grant-steering]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;
    const uint32_t srcId = 1001U;
    const uint32_t dstId = 2001U;

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    REQUIRE(HostTestHooks::p25SeedGrant(*harness.m_control, srcId, dstId, false));

    HostTestHooks::p25VoiceChannelReleaseGrant(*harness.m_control, dstId);
    CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, dstId));
}

TEST_CASE("P25 active unit-to-unit call continues with a grant instead of another answer request",
    "[p25][host][control][u2u][procedure][continuation]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;
    const uint32_t caller = 5519007U;
    const uint32_t called = 5519001U;
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureU2U(*harness.m_control, true);
    HostTestHooks::p25RegisterUnit(*harness.m_control, caller);

    // The post-answer grant is answering unit -> original caller.
    REQUIRE(HostTestHooks::p25SeedU2UGrant(*harness.m_control, called, caller));
    HostTestHooks::p25VoiceChannelReleaseGrant(*harness.m_control, caller);
    REQUIRE(HostTestHooks::p25IsU2UGranted(*harness.m_control, caller, called));
    REQUIRE(HostTestHooks::p25U2UGrantSource(*harness.m_control, caller, called) == called);
    REQUIRE(HostTestHooks::p25U2UGrantTarget(*harness.m_control, caller, called) == caller);

    buildUUVchRequest(caller, called, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));

    CHECK(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 0U);
    CHECK(HostTestHooks::p25IsGranted(*harness.m_control, caller));
    CHECK(HostTestHooks::p25IsU2UGranted(*harness.m_control, caller, called));
    CHECK(HostTestHooks::p25U2UGrantSource(*harness.m_control, caller, called) == caller);
    CHECK(HostTestHooks::p25U2UGrantTarget(*harness.m_control, caller, called) == called);
}

TEST_CASE("P25 MFID transactions are isolated by subscriber pair and LCO",
    "[p25][host][control][mfid]")
{
    P25HostHarness harness;
    const uint32_t caller = 5519008U;
    const uint32_t called = 5519007U;
    const uint8_t u2uLco = p25::defines::TSBKO::IOSP_UU_VCH;
    const uint8_t alertLco = p25::defines::TSBKO::IOSP_CALL_ALRT;

    HostTestHooks::p25StoreMFId(*harness.m_control, caller, called, u2uLco, 0x90U, 10U);
    HostTestHooks::p25StoreMFId(*harness.m_control, caller, called, alertLco, 0xA4U, 10U);
    HostTestHooks::p25StoreMFId(*harness.m_control, called, caller, u2uLco, 0xB0U, 10U);

    CHECK(HostTestHooks::p25TransactionMFId(*harness.m_control, caller, called, u2uLco, 0x00U) == 0x90U);
    CHECK(HostTestHooks::p25TransactionMFId(*harness.m_control, caller, called, alertLco, 0x00U) == 0xA4U);
    CHECK(HostTestHooks::p25TransactionMFId(*harness.m_control, called, caller, u2uLco, 0x00U) == 0xB0U);
    CHECK(HostTestHooks::p25TransactionMFId(*harness.m_control, caller, called + 1U, u2uLco, 0x55U) == 0x55U);
}

TEST_CASE("P25 MFID transaction replacement does not disturb legacy fallback state",
    "[p25][host][control][mfid][regression]")
{
    P25HostHarness harness;
    const uint32_t srcId = 1001U;
    const uint32_t dstId = 2001U;
    const uint8_t lco = p25::defines::TSBKO::IOSP_GRP_VCH;

    HostTestHooks::p25SetLastMFId(*harness.m_control, 0x90U);
    CHECK(HostTestHooks::p25LastMFId(*harness.m_control) == 0x90U);
    CHECK(HostTestHooks::p25TransactionMFId(*harness.m_control, srcId, dstId, lco,
        HostTestHooks::p25LastMFId(*harness.m_control)) == 0x90U);

    HostTestHooks::p25StoreMFId(*harness.m_control, srcId, dstId, lco, 0xA4U, 10U);
    CHECK(HostTestHooks::p25TransactionMFId(*harness.m_control, srcId, dstId, lco, 0x90U) == 0xA4U);
    CHECK(HostTestHooks::p25LastMFId(*harness.m_control) == 0x90U);

    HostTestHooks::p25StoreMFId(*harness.m_control, srcId, dstId, lco, 0xB0U, 10U);
    CHECK(HostTestHooks::p25TransactionMFId(*harness.m_control, srcId, dstId, lco, 0x90U) == 0xB0U);
    CHECK(HostTestHooks::p25LastMFId(*harness.m_control) == 0x90U);
}

TEST_CASE("P25 MFID transaction cleanup is exact and subscriber scoped",
    "[p25][host][control][mfid][cleanup]")
{
    P25HostHarness harness;
    const uint8_t u2uLco = p25::defines::TSBKO::IOSP_UU_VCH;
    const uint8_t alertLco = p25::defines::TSBKO::IOSP_CALL_ALRT;

    HostTestHooks::p25StoreMFId(*harness.m_control, 1001U, 2001U, u2uLco, 0x90U, 10U);
    HostTestHooks::p25StoreMFId(*harness.m_control, 1002U, 2002U, u2uLco, 0xA4U, 10U);
    HostTestHooks::p25StoreMFId(*harness.m_control, 1001U, 2001U, alertLco, 0xB0U, 10U);

    HostTestHooks::p25ClearMFId(*harness.m_control, 1001U, 2001U, u2uLco);
    CHECK_FALSE(HostTestHooks::p25HasMFIdTransaction(*harness.m_control, 1001U, 2001U, u2uLco));
    CHECK(HostTestHooks::p25HasMFIdTransaction(*harness.m_control, 1002U, 2002U, u2uLco));
    CHECK(HostTestHooks::p25HasMFIdTransaction(*harness.m_control, 1001U, 2001U, alertLco));

    HostTestHooks::p25StoreMFId(*harness.m_control, 1001U, 2001U, u2uLco, 0x90U, 10U);
    HostTestHooks::p25ClearMFIds(*harness.m_control, u2uLco, 2001U);
    CHECK_FALSE(HostTestHooks::p25HasMFIdTransaction(*harness.m_control, 1001U, 2001U, u2uLco));
    CHECK(HostTestHooks::p25HasMFIdTransaction(*harness.m_control, 1002U, 2002U, u2uLco));
    CHECK(HostTestHooks::p25HasMFIdTransaction(*harness.m_control, 1001U, 2001U, alertLco));

    HostTestHooks::p25ClearMFIds(*harness.m_control, u2uLco);
    CHECK_FALSE(HostTestHooks::p25HasMFIdTransaction(*harness.m_control, 1002U, 2002U, u2uLco));
    CHECK(HostTestHooks::p25HasMFIdTransaction(*harness.m_control, 1001U, 2001U, alertLco));
}

TEST_CASE("P25 orphaned MFID transactions expire without changing legacy fallback",
    "[p25][host][control][mfid][expiry][regression]")
{
    P25HostHarness harness;
    const uint32_t srcId = 1001U;
    const uint32_t dstId = 2001U;
    const uint8_t lco = p25::defines::TSBKO::IOSP_CALL_ALRT;

    HostTestHooks::p25SetLastMFId(*harness.m_control, 0x90U);
    HostTestHooks::p25StoreMFId(*harness.m_control, srcId, dstId, lco, 0xA4U, 1U);
    REQUIRE(HostTestHooks::p25HasMFIdTransaction(*harness.m_control, srcId, dstId, lco));

    HostTestHooks::p25ClockU2U(*harness.m_control, 2000U);

    CHECK_FALSE(HostTestHooks::p25HasMFIdTransaction(*harness.m_control, srcId, dstId, lco));
    CHECK(HostTestHooks::p25TransactionMFId(*harness.m_control, srcId, dstId, lco,
        HostTestHooks::p25LastMFId(*harness.m_control)) == 0x90U);
    CHECK(HostTestHooks::p25LastMFId(*harness.m_control) == 0x90U);
}

TEST_CASE("P25 conventional host accepts and acknowledges an emergency alarm TSBK",
    "[p25][host][control][emergency][conventional]")
{
    P25HostHarness harness;
    const uint32_t srcId = 1001U;
    const uint16_t dstId = 2001U;
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    uint8_t response[p25::defines::P25_TSDU_FRAME_LENGTH_BYTES + 2U];

    buildEmergencyAlarmRequest(srcId, dstId, 0x00U, 0x01U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));

    CHECK(harness.m_control->getFrame(response) > 0U);
}

TEST_CASE("P25 trunking host rejects an emergency alarm from an unregistered unit",
    "[p25][host][control][emergency][trunking]")
{
    P25HostHarness harness;
    const uint32_t srcId = 1001U;
    const uint16_t dstId = 2001U;
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    HostTestHooks::p25ConfigureU2U(*harness.m_control, false);
    buildEmergencyAlarmRequest(srcId, dstId, 0x00U, 0x00U, raw);
    CHECK_FALSE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
}

TEST_CASE("P25 conventional host accepts and acknowledges emergency alarm cancellation",
    "[p25][host][control][emergency][conventional]")
{
    P25HostHarness harness;
    const uint32_t srcId = 1001U;
    const uint16_t dstId = 2001U;
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    uint8_t response[p25::defines::P25_TSDU_FRAME_LENGTH_BYTES + 2U];

    buildEmergencyAlarmCancel(srcId, dstId, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK(harness.m_control->getFrame(response) > 0U);
}

TEST_CASE("P25 trunking host accepts an emergency alarm from a registered unit",
    "[p25][host][control][emergency][trunking]")
{
    P25HostHarness harness;
    const uint32_t srcId = 1001U;
    const uint16_t dstId = 2001U;
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    HostTestHooks::p25ConfigureU2U(*harness.m_control, false);
    HostTestHooks::p25RegisterUnit(*harness.m_control, srcId);
    buildEmergencyAlarmRequest(srcId, dstId, 0x01U, 0x00U, raw);
    CHECK(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
}

TEST_CASE("P25 unit-to-unit cancellation cleanup releases only private call state",
    "[p25][host][control][u2u][procedure][cancel]")
{
    P25HostHarness harness;
    const uint32_t privateChannelNo = 1U;
    const uint32_t groupChannelNo = 2U;
    const uint32_t caller = 5519007U;
    const uint32_t called = 5519001U;
    const uint32_t groupSrcId = 1001U;
    const uint32_t groupDstId = 2001U;
    harness.m_chLookup.setRFChData(privateChannelNo, lookups::VoiceChData(1U, privateChannelNo, "", 0U, ""));
    harness.m_chLookup.setRFChData(groupChannelNo, lookups::VoiceChData(1U, groupChannelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(privateChannelNo));
    REQUIRE(harness.m_chLookup.initializeRFCh(groupChannelNo));
    HostTestHooks::p25RegisterUnit(*harness.m_control, caller);
    REQUIRE(HostTestHooks::p25SeedU2UGrant(*harness.m_control, caller, called));
    REQUIRE(HostTestHooks::p25SeedGrant(*harness.m_control, groupSrcId, groupDstId, false));

    REQUIRE(HostTestHooks::p25ReleaseU2UGrant(*harness.m_control, caller));

    CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, caller, called));
    CHECK(HostTestHooks::p25U2UGrantSource(*harness.m_control, caller, called) == 0U);
    CHECK(HostTestHooks::p25U2UGrantTarget(*harness.m_control, caller, called) == 0U);
    CHECK(HostTestHooks::p25IsGranted(*harness.m_control, groupDstId));
}

TEST_CASE("P25 cancel service request clears pending unit-to-unit setup",
    "[p25][host][control][u2u][procedure][cancel]")
{
    P25HostHarness harness;
    const uint32_t caller = 5519008U;
    const uint32_t called = 5519007U;
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    HostTestHooks::p25ConfigureU2U(*harness.m_control, true);
    HostTestHooks::p25RegisterUnit(*harness.m_control, caller);

    buildUUVchRequest(caller, called, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    REQUIRE(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 1U);

    buildCancelServiceRequest(called, p25::defines::TSBKO::IOSP_UU_ANS, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));

    CHECK(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 0U);
    CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, caller, called));
}

TEST_CASE("P25 unit-to-unit availability-check procedure grants only after proceed",
    "[p25][host][control][u2u][procedure]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;
    const uint32_t caller = 5519008U;
    const uint32_t called = 5519007U;
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureU2U(*harness.m_control, true);
    HostTestHooks::p25RegisterUnit(*harness.m_control, caller);

    buildUUVchRequest(caller, called, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 1U);
    CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, caller));
    CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, called));

    buildUUAnswerResponse(called, caller, p25::defines::ResponseCode::ANS_WAIT, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, caller));
    CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, called));

    buildUUAnswerResponse(called, caller, p25::defines::ResponseCode::ANS_PROCEED, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK(HostTestHooks::p25IsGranted(*harness.m_control, caller));
    CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, called));
    CHECK(HostTestHooks::p25IsU2UGranted(*harness.m_control, called, caller));
    CHECK(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 0U);

    // A duplicate final response is no longer correlated and must not create
    // another grant or pending transaction.
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 0U);
    CHECK(HostTestHooks::p25IsU2UGranted(*harness.m_control, caller, called));
}

TEST_CASE("P25 unit-to-unit deny consumes the availability transaction without a grant",
    "[p25][host][control][u2u][procedure]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;
    const uint32_t caller = 5519008U;
    const uint32_t called = 5519007U;
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureU2U(*harness.m_control, true);
    HostTestHooks::p25RegisterUnit(*harness.m_control, caller);
    HostTestHooks::p25RegisterUnit(*harness.m_control, called);

    buildUUVchRequest(caller, called, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    REQUIRE(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 1U);

    buildUUAnswerResponse(called, caller, p25::defines::ResponseCode::ANS_DENY, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 0U);
    CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, caller, called));
}

TEST_CASE("P25 unit-to-unit rejects unsolicited and mismatched answer responses",
    "[p25][host][control][u2u][procedure]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;
    const uint32_t caller = 5519008U;
    const uint32_t called = 5519007U;
    const uint32_t unrelatedCaller = 5519006U;
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureU2U(*harness.m_control, true);
    HostTestHooks::p25RegisterUnit(*harness.m_control, caller);
    HostTestHooks::p25RegisterUnit(*harness.m_control, called);
    HostTestHooks::p25RegisterUnit(*harness.m_control, unrelatedCaller);

    buildUUAnswerResponse(called, caller, p25::defines::ResponseCode::ANS_PROCEED, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, caller));

    buildUUVchRequest(caller, called, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    buildUUAnswerResponse(called, unrelatedCaller, p25::defines::ResponseCode::ANS_PROCEED, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, unrelatedCaller));
}

TEST_CASE("P25 unit-to-unit availability transaction expires before a late response",
    "[p25][host][control][u2u][procedure]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;
    const uint32_t caller = 5519008U;
    const uint32_t called = 5519007U;
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureU2U(*harness.m_control, true);
    HostTestHooks::p25RegisterUnit(*harness.m_control, caller);
    HostTestHooks::p25RegisterUnit(*harness.m_control, called);

    buildUUVchRequest(caller, called, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    REQUIRE(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 1U);

    HostTestHooks::p25ClockU2U(*harness.m_control, 16000U);
    REQUIRE(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 0U);

    buildUUAnswerResponse(called, caller, p25::defines::ResponseCode::ANS_PROCEED, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, caller, called));
}

TEST_CASE("P25 unit-to-unit without availability check grants the request immediately",
    "[p25][host][control][u2u][procedure]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;
    const uint32_t caller = 5519008U;
    const uint32_t called = 5519007U;
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureU2U(*harness.m_control, false);
    HostTestHooks::p25RegisterUnit(*harness.m_control, caller);

    buildUUVchRequest(caller, called, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK(HostTestHooks::p25IsGranted(*harness.m_control, called));
    CHECK(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 1U);

    // A manual-answer SU may respond after the unchecked grant has expired.
    // The response is correlated to the original request and must re-establish
    // the same private call without accepting an unsolicited answer response.
    REQUIRE(HostTestHooks::p25ReleaseGrant(*harness.m_control, called));
    CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, caller, called));

    buildUUAnswerResponse(called, caller, p25::defines::ResponseCode::ANS_PROCEED, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK(HostTestHooks::p25IsU2UGranted(*harness.m_control, caller, called));
    CHECK(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 0U);
}

TEST_CASE("P25 unit-to-unit network answer completes the originating-site transaction",
    "[p25][host][control][u2u][procedure][network]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;
    const uint32_t caller = 5519008U;
    const uint32_t called = 5519007U;
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureU2U(*harness.m_control, true);
    HostTestHooks::p25RegisterUnit(*harness.m_control, caller);
    HostTestHooks::p25RegisterUnit(*harness.m_control, called);

    buildUUVchRequest(caller, called, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    REQUIRE(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 1U);

    buildUUAnswerResponse(called, caller, p25::defines::ResponseCode::ANS_PROCEED, raw);
    REQUIRE(HostTestHooks::p25ProcessNetworkRawTSBK(*harness.m_control, raw));
    CHECK(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 0U);
    CHECK(HostTestHooks::p25IsGranted(*harness.m_control, caller));
    CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, called));
    CHECK(HostTestHooks::p25IsU2UGranted(*harness.m_control, caller, called));
}

TEST_CASE("P25 unit-to-unit target site correlates a network answer request with the RF response",
    "[p25][host][control][u2u][procedure][network]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;
    const uint32_t caller = 5519008U;
    const uint32_t called = 5519007U;
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureU2U(*harness.m_control, true);
    HostTestHooks::p25RegisterUnit(*harness.m_control, called);

    buildUUAnswerRequest(caller, called, raw);
    REQUIRE(HostTestHooks::p25ProcessNetworkRawTSBK(*harness.m_control, raw));
    REQUIRE(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 1U);

    buildUUAnswerResponse(called, caller, p25::defines::ResponseCode::ANS_PROCEED, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 0U);
    CHECK(HostTestHooks::p25IsGranted(*harness.m_control, caller));
    CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, called));
    CHECK(HostTestHooks::p25IsU2UGranted(*harness.m_control, caller, called));
}

TEST_CASE("P25 network answer request is ignored outside the target unit site",
    "[p25][host][control][u2u][procedure][network]")
{
    P25HostHarness harness;
    const uint32_t caller = 5519008U;
    const uint32_t called = 5519007U;
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    HostTestHooks::p25ConfigureU2U(*harness.m_control, true);
    buildUUAnswerRequest(caller, called, raw);

    REQUIRE(HostTestHooks::p25ProcessNetworkRawTSBK(*harness.m_control, raw));
    CHECK(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 0U);
    CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, caller, called));
}

TEST_CASE("P25 host preserves encrypted network call parameters", "[p25][host][control][crypto]")
{
    P25HostHarness harness;
    p25::lc::LC control;
    control.setLCO(p25::defines::LCO::GROUP);
    control.setMFId(p25::defines::MFG_STANDARD);
    control.setSrcId(1001U);
    control.setDstId(2001U);
    control.setEncrypted(true);
    control.setAlgId(p25::defines::ALGO_AES_256);
    control.setKId(0x1234U);
    const uint8_t mi[p25::defines::MI_LENGTH_BYTES] = {
        0x01U, 0x23U, 0x45U, 0x67U, 0x89U, 0xABU, 0xCDU, 0xEFU, 0x10U
    };
    control.setMI(mi);
    p25::data::LowSpeedData lsd;

    HostTestHooks::p25StartNetCall(*harness.m_control, control, lsd);
    HostTestHooks::p25UpdateNetEncryption(*harness.m_control, control, lsd);
    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    REQUIRE(HostTestHooks::p25NetAlgId(*harness.m_control) == p25::defines::ALGO_AES_256);
    REQUIRE(HostTestHooks::p25NetKId(*harness.m_control) == 0x1234U);

    uint8_t actualMI[p25::defines::MI_LENGTH_BYTES] = {};
    HostTestHooks::p25NetMI(*harness.m_control, actualMI);
    REQUIRE(::memcmp(actualMI, mi, sizeof(mi)) == 0);
}

TEST_CASE("P25 host arms the network watchdog when network voice starts", "[p25][host][control]")
{
    P25HostHarness harness;

    harness.startNetworkVoiceCall();

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    REQUIRE(HostTestHooks::p25NetworkWatchdog(*harness.m_control).isRunning());
    REQUIRE_FALSE(HostTestHooks::p25NetworkWatchdog(*harness.m_control).hasExpired());
}

TEST_CASE("P25 host watchdog expiry returns network voice to idle", "[p25][host][control]")
{
    P25HostHarness harness;
    harness.startNetworkVoiceCall();

    HostTestHooks::p25NetworkWatchdog(*harness.m_control).clock(expireTimerTicks(HostTestHooks::p25NetworkWatchdog(*harness.m_control)));
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE(HostTestHooks::p25TailOnIdle(*harness.m_control));
    REQUIRE_FALSE(HostTestHooks::p25NetworkWatchdog(*harness.m_control).isRunning());
}

TEST_CASE("P25 watchdog expiry resets network stream state", "[p25][host][control][net][stream]")
{
    P25HostHarness harness(true, true);
    harness.startNetworkVoiceCall();

    REQUIRE(harness.network() != nullptr);
    REQUIRE(harness.network()->resetP25Count() == 0U);

    HostTestHooks::p25NetworkWatchdog(*harness.m_control).clock(expireTimerTicks(HostTestHooks::p25NetworkWatchdog(*harness.m_control)));
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE(harness.network()->resetP25Count() == 1U);
}

TEST_CASE("P25 network watchdog expiry preserves RF steering until RF hang expiry", "[p25][host][control][grant-steering]")
{
    P25HostHarness harness;
    const uint32_t channelNo = 1U;
    const uint32_t srcId = 1001U;
    const uint32_t dstId = 2001U;

    harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
    HostTestHooks::p25ConfigureRFGrantSteering(*harness.m_control, true, false);

    harness.m_control->grantTG(srcId, dstId, true);
    REQUIRE(HostTestHooks::p25RFLastDstId(*harness.m_control) == dstId);
    REQUIRE(HostTestHooks::p25RFTGHang(*harness.m_control).isRunning());

    harness.startNetworkVoiceCall(srcId, dstId);
    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    REQUIRE(HostTestHooks::p25RFTGHang(*harness.m_control).isRunning());

    HostTestHooks::p25NetworkWatchdog(*harness.m_control).clock(
        expireTimerTicks(HostTestHooks::p25NetworkWatchdog(*harness.m_control)));
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE(HostTestHooks::p25RFLastDstId(*harness.m_control) == dstId);
    REQUIRE(HostTestHooks::p25RFTGHang(*harness.m_control).isRunning());

    HostTestHooks::p25RFTGHang(*harness.m_control).clock(
        expireTimerTicks(HostTestHooks::p25RFTGHang(*harness.m_control)));
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25RFLastDstId(*harness.m_control) == 0U);
    REQUIRE_FALSE(HostTestHooks::p25RFTGHang(*harness.m_control).isRunning());
}

TEST_CASE("P25 host net hang expiry clears active network voice state", "[p25][host][control]")
{
    P25HostHarness harness;
    harness.startNetworkVoiceCall();

    HostTestHooks::p25NetTGHang(*harness.m_control).clock(expireTimerTicks(HostTestHooks::p25NetTGHang(*harness.m_control)));
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE(HostTestHooks::p25TailOnIdle(*harness.m_control));
    REQUIRE(HostTestHooks::p25NetLastDstId(*harness.m_control) == 0U);
    REQUIRE(HostTestHooks::p25NetLastSrcId(*harness.m_control) == 0U);
    REQUIRE_FALSE(HostTestHooks::p25NetworkWatchdog(*harness.m_control).isRunning());
}

TEST_CASE("P25 net hang expiry resets network stream state", "[p25][host][control][net][stream]")
{
    P25HostHarness harness(true, true);
    harness.startNetworkVoiceCall();

    REQUIRE(harness.network() != nullptr);
    REQUIRE(harness.network()->resetP25Count() == 0U);

    HostTestHooks::p25NetTGHang(*harness.m_control).clock(expireTimerTicks(HostTestHooks::p25NetTGHang(*harness.m_control)));
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE(harness.network()->resetP25Count() == 1U);
}

TEST_CASE("P25 recovers inconsistent net state via network reset", "[p25][host][control][net][stream]")
{
    P25HostHarness harness(true, true);

    REQUIRE(harness.network() != nullptr);
    REQUIRE(harness.network()->resetP25Count() == 0U);

    // Simulate a stream lockup/inconsistency: non-idle net state with no last dst and stopped watchdog.
    HostTestHooks::p25SetNetState(*harness.m_control, RS_NET_AUDIO, 0U, 0U);
    HostTestHooks::p25NetworkWatchdog(*harness.m_control).stop();

    p25::lc::LC control;
    control.setLCO(p25::defines::LCO::GROUP);
    control.setSrcId(1001U);
    control.setDstId(2001U);

    (void)HostTestHooks::p25TerminateNetCall(*harness.m_control, control, p25::defines::DUID::TDU);

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE(harness.network()->resetP25Count() == 1U);
}

TEST_CASE("P25 host e2e loopback handles missed frames without dropping active call", "[p25][host][control][net][e2e]")
{
    P25HostHarness harness;
    harness.startNetworkVoiceCall(1001U, 2001U);

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    REQUIRE(HostTestHooks::p25NetLastSrcId(*harness.m_control) == 1001U);
    REQUIRE(HostTestHooks::p25NetLastDstId(*harness.m_control) == 2001U);

    // Follow-on network traffic on the same call should keep the call active.
    harness.startNetworkVoiceCall(1001U, 2001U);

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    REQUIRE(HostTestHooks::p25NetworkWatchdog(*harness.m_control).isRunning());
    REQUIRE(HostTestHooks::p25NetLastSrcId(*harness.m_control) == 1001U);
    REQUIRE(HostTestHooks::p25NetLastDstId(*harness.m_control) == 2001U);
}

TEST_CASE("P25 host e2e loopback handles out-of-order frames without dropping active call", "[p25][host][control][net][e2e]")
{
    P25HostHarness harness;
    harness.startNetworkVoiceCall(1501U, 2501U);

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    REQUIRE(HostTestHooks::p25NetLastSrcId(*harness.m_control) == 1501U);
    REQUIRE(HostTestHooks::p25NetLastDstId(*harness.m_control) == 2501U);

    // Re-entrant same-destination network audio remains active.
    harness.startNetworkVoiceCall(1501U, 2501U);

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    REQUIRE(HostTestHooks::p25NetworkWatchdog(*harness.m_control).isRunning());
    REQUIRE(HostTestHooks::p25NetLastSrcId(*harness.m_control) == 1501U);
    REQUIRE(HostTestHooks::p25NetLastDstId(*harness.m_control) == 2501U);
}

TEST_CASE("P25 host e2e loopback handles dropped call terminator and returns idle", "[p25][host][control][net][e2e]")
{
    P25HostHarness harness;
    harness.startNetworkVoiceCall(1101U, 2101U);

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);

    p25::lc::LC control;
    control.setLCO(p25::defines::LCO::GROUP);
    control.setSrcId(1101U);
    control.setDstId(2101U);
    REQUIRE(HostTestHooks::p25TerminateNetCall(*harness.m_control, control, p25::defines::DUID::TDU));

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE(HostTestHooks::p25TailOnIdle(*harness.m_control));
    REQUIRE_FALSE(HostTestHooks::p25NetworkWatchdog(*harness.m_control).isRunning());
}

TEST_CASE("P25 host e2e loopback times out stale call and resets stream state", "[p25][host][control][net][e2e]")
{
    P25HostHarness harness(true, true);
    harness.startNetworkVoiceCall(1201U, 2201U);

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    REQUIRE(harness.network()->resetP25Count() == 0U);

    HostTestHooks::p25NetworkWatchdog(*harness.m_control).clock(expireTimerTicks(HostTestHooks::p25NetworkWatchdog(*harness.m_control)));
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE(harness.network()->resetP25Count() == 1U);
}

TEST_CASE("P25 host e2e loopback times out a stream before call state starts", "[p25][host][control][net][e2e]")
{
    const uint16_t hostPort = reserveLoopbackPort();
    const uint16_t senderPort = reserveLoopbackPort();
    REQUIRE(hostPort != 0U);
    REQUIRE(senderPort != 0U);
    REQUIRE(hostPort != senderPort);

    const uint32_t hostPeerId = 6007U;
    const uint32_t staleStream = 0x500101U;
    const uint32_t nextStream = 0x500102U;

    P25HostHarness harness(true, true, hostPort, hostPeerId);
    P25TestNetwork sender(senderPort, 6008U);

    REQUIRE(harness.network() != nullptr);
    REQUIRE(harness.network()->activateLoopback("127.0.0.1", senderPort));
    REQUIRE(sender.activateLoopback("127.0.0.1", hostPort));

    REQUIRE(sender.sendP25LDU1Frame(hostPeerId, staleStream, 400U, 1301U, 2301U));

    for (uint32_t i = 0U; i < 40U; i++) {
        sender.clock(1U);
        harness.network()->clock(1U);
        harness.m_control->clock();
        if (harness.network()->rxP25StreamId() == staleStream) {
            break;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    REQUIRE(harness.network()->rxP25StreamId() == staleStream);
    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE(HostTestHooks::p25NetworkWatchdog(*harness.m_control).isRunning());

    HostTestHooks::p25NetworkWatchdog(*harness.m_control).clock(expireTimerTicks(HostTestHooks::p25NetworkWatchdog(*harness.m_control)));
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE(harness.network()->rxP25StreamId() == 0U);

    REQUIRE(sender.sendP25LDU1Frame(hostPeerId, nextStream, 500U, 1301U, 2301U));
    REQUIRE(sender.sendP25LDU2Frame(hostPeerId, nextStream, 501U, 1301U, 2301U));

    for (uint32_t i = 0U; i < 40U; i++) {
        sender.clock(1U);
        harness.network()->clock(1U);
        harness.m_control->clock();
        if (HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO) {
            break;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    REQUIRE(harness.network()->rxP25StreamId() == nextStream);
}

TEST_CASE("P25 host e2e loopback preserves a continuing network stream across an RF collision", "[p25][host][control][net][e2e]")
{
    const uint16_t hostPort = reserveLoopbackPort();
    const uint16_t senderPort = reserveLoopbackPort();
    REQUIRE(hostPort != 0U);
    REQUIRE(senderPort != 0U);
    REQUIRE(hostPort != senderPort);

    const uint32_t hostPeerId = 6009U;
    const uint32_t streamId = 0x500201U;

    P25HostHarness harness(true, true, hostPort, hostPeerId);
    P25TestNetwork sender(senderPort, 6010U);

    REQUIRE(harness.network() != nullptr);
    REQUIRE(harness.network()->activateLoopback("127.0.0.1", senderPort));
    REQUIRE(sender.activateLoopback("127.0.0.1", hostPort));

    HostTestHooks::p25SetRFCall(*harness.m_control, 1401U, 2401U);
    REQUIRE(sender.sendP25LDU1Frame(hostPeerId, streamId, 600U, 1501U, 2501U));

    for (uint32_t i = 0U; i < 40U; i++) {
        sender.clock(1U);
        harness.network()->clock(1U);
        harness.m_control->clock();
        if (harness.network()->rxP25StreamId() == streamId &&
            HostTestHooks::p25NetworkWatchdog(*harness.m_control).isRunning()) {
            break;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE(harness.network()->rxP25StreamId() == streamId);
    REQUIRE(harness.network()->resetP25Count() == 0U);

    HostTestHooks::p25NetworkWatchdog(*harness.m_control).clock(expireTimerTicks(HostTestHooks::p25NetworkWatchdog(*harness.m_control)));
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25NetworkWatchdog(*harness.m_control).hasExpired());
    REQUIRE(harness.network()->rxP25StreamId() == streamId);
    REQUIRE(harness.network()->resetP25Count() == 0U);

    HostTestHooks::p25ClearRFCall(*harness.m_control);
    REQUIRE(sender.sendP25LDU1Frame(hostPeerId, streamId, 601U, 1501U, 2501U));
    REQUIRE(sender.sendP25LDU2Frame(hostPeerId, streamId, 602U, 1501U, 2501U));

    for (uint32_t i = 0U; i < 40U; i++) {
        sender.clock(1U);
        harness.network()->clock(1U);
        harness.m_control->clock();
        if (HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO) {
            break;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    REQUIRE(harness.network()->rxP25StreamId() == streamId);
    REQUIRE(harness.network()->resetP25Count() == 0U);
}

TEST_CASE("P25 host e2e loopback clears a stopped network stream after an RF collision", "[p25][host][control][net][e2e]")
{
    const uint16_t hostPort = reserveLoopbackPort();
    const uint16_t senderPort = reserveLoopbackPort();
    REQUIRE(hostPort != 0U);
    REQUIRE(senderPort != 0U);
    REQUIRE(hostPort != senderPort);

    const uint32_t hostPeerId = 6011U;
    const uint32_t streamId = 0x500202U;

    P25HostHarness harness(true, true, hostPort, hostPeerId);
    P25TestNetwork sender(senderPort, 6012U);

    REQUIRE(harness.network() != nullptr);
    REQUIRE(harness.network()->activateLoopback("127.0.0.1", senderPort));
    REQUIRE(sender.activateLoopback("127.0.0.1", hostPort));

    HostTestHooks::p25SetRFCall(*harness.m_control, 1401U, 2401U);
    REQUIRE(sender.sendP25LDU1Frame(hostPeerId, streamId, 700U, 1501U, 2501U));

    for (uint32_t i = 0U; i < 40U; i++) {
        sender.clock(1U);
        harness.network()->clock(1U);
        harness.m_control->clock();
        if (harness.network()->rxP25StreamId() == streamId &&
            HostTestHooks::p25NetworkWatchdog(*harness.m_control).isRunning()) {
            break;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE(harness.network()->rxP25StreamId() == streamId);
    REQUIRE(harness.network()->resetP25Count() == 0U);

    HostTestHooks::p25NetworkWatchdog(*harness.m_control).clock(expireTimerTicks(HostTestHooks::p25NetworkWatchdog(*harness.m_control)));
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25NetworkWatchdog(*harness.m_control).hasExpired());
    REQUIRE(harness.network()->rxP25StreamId() == streamId);
    REQUIRE(harness.network()->resetP25Count() == 0U);

    HostTestHooks::p25ClearRFCall(*harness.m_control);
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE_FALSE(HostTestHooks::p25NetworkWatchdog(*harness.m_control).isRunning());
    REQUIRE(harness.network()->rxP25StreamId() == 0U);
    REQUIRE(harness.network()->resetP25Count() == 1U);
}

TEST_CASE("P25 host e2e loopback enforces stream lock until active stream terminates", "[p25][host][control][net][e2e]")
{
    const uint16_t hostPort = reserveLoopbackPort();
    const uint16_t senderPort = reserveLoopbackPort();
    REQUIRE(hostPort != 0U);
    REQUIRE(senderPort != 0U);
    REQUIRE(hostPort != senderPort);

    const uint32_t hostPeerId = 6007U;
    const uint32_t streamA = 0x500101U;
    const uint32_t streamB = 0x500102U;

    P25HostHarness harness(true, true, hostPort, hostPeerId);
    P25TestNetwork sender(senderPort, 6008U);

    REQUIRE(harness.network() != nullptr);
    REQUIRE(harness.network()->activateLoopback("127.0.0.1", senderPort));
    REQUIRE(sender.activateLoopback("127.0.0.1", hostPort));

    // Start call on stream A.
    REQUIRE(sender.sendP25LDU1Frame(hostPeerId, streamA, 400U, 1301U, 2301U));
    REQUIRE(sender.sendP25LDU2Frame(hostPeerId, streamA, 401U, 1301U, 2301U));

    for (uint32_t i = 0U; i < 40U; i++) {
        sender.clock(1U);
        harness.network()->clock(1U);
        harness.m_control->clock();
        if (HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO) {
            break;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    REQUIRE(HostTestHooks::p25NetLastSrcId(*harness.m_control) == 1301U);
    REQUIRE(HostTestHooks::p25NetLastDstId(*harness.m_control) == 2301U);
    REQUIRE(harness.network()->rxP25StreamId() == streamA);

    // Competing stream B should be ignored while stream A is active and locked.
    REQUIRE(sender.sendP25LDU1Frame(hostPeerId, streamB, 500U, 1301U, 2301U));
    REQUIRE(sender.sendP25LDU2Frame(hostPeerId, streamB, 501U, 1301U, 2301U));

    for (uint32_t i = 0U; i < 30U; i++) {
        sender.clock(1U);
        harness.network()->clock(1U);
        harness.m_control->clock();
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    REQUIRE(HostTestHooks::p25NetLastSrcId(*harness.m_control) == 1301U);
    REQUIRE(HostTestHooks::p25NetLastDstId(*harness.m_control) == 2301U);
    REQUIRE(harness.network()->rxP25StreamId() == streamA);

    // End stream A; stream lock should be released.
    REQUIRE(sender.sendP25TDUFrame(hostPeerId, streamA, RTP_END_OF_CALL_SEQ, 1301U, 2301U));

    for (uint32_t i = 0U; i < 50U; i++) {
        sender.clock(1U);
        harness.network()->clock(1U);
        harness.m_control->clock();
        if (HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE) {
            break;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE(harness.network()->rxP25StreamId() == 0U);

    // Now stream B should be admitted after stream A terminates.
    REQUIRE(sender.sendP25LDU1Frame(hostPeerId, streamB, 502U, 1301U, 2301U));
    REQUIRE(sender.sendP25LDU2Frame(hostPeerId, streamB, 503U, 1301U, 2301U));

    for (uint32_t i = 0U; i < 40U; i++) {
        sender.clock(1U);
        harness.network()->clock(1U);
        harness.m_control->clock();
        if (HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO) {
            break;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    REQUIRE(harness.network()->rxP25StreamId() == streamB);
}

TEST_CASE("P25 host drops denied streams before receive stream selection", "[p25][host][control][net][e2e][acl]")
{
    const uint16_t hostPort = reserveLoopbackPort();
    const uint16_t senderPort = reserveLoopbackPort();
    REQUIRE(hostPort != 0U);
    REQUIRE(senderPort != 0U);
    REQUIRE(hostPort != senderPort);

    const uint32_t hostPeerId = 6013U;
    const uint32_t deniedStream = 0x500301U;
    const uint32_t allowedStream = 0x500302U;
    const uint32_t srcId = 5199083U;
    const uint32_t deniedDstId = 8384U;
    const uint32_t allowedDstId = 212U;

    P25HostHarness harness(true, true, hostPort, hostPeerId, false, true);
    P25TestNetwork sender(senderPort, 6014U);
    harness.m_tidLookup.addEntry(admissionRule(allowedDstId, {}));

    REQUIRE(harness.network() != nullptr);
    REQUIRE(harness.network()->activateLoopback("127.0.0.1", senderPort));
    REQUIRE(sender.activateLoopback("127.0.0.1", hostPort));

    REQUIRE(sender.sendP25LDU1Frame(hostPeerId, deniedStream, 800U, srcId, deniedDstId));
    REQUIRE(sender.sendP25LDU2Frame(hostPeerId, deniedStream, 801U, srcId, deniedDstId));
    REQUIRE(sender.sendP25LDU1Frame(hostPeerId, allowedStream, 802U, srcId, allowedDstId));
    REQUIRE(sender.sendP25LDU2Frame(hostPeerId, allowedStream, 803U, srcId, allowedDstId));

    for (uint32_t i = 0U; i < 50U; i++) {
        sender.clock(1U);
        harness.network()->clock(1U);
        harness.m_control->clock();
        if (HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO)
            break;

        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    REQUIRE(HostTestHooks::p25NetLastSrcId(*harness.m_control) == srcId);
    REQUIRE(HostTestHooks::p25NetLastDstId(*harness.m_control) == allowedDstId);
    REQUIRE(harness.network()->rxP25StreamId() == allowedStream);
    REQUIRE(harness.network()->resetP25Count() == 0U);
}

TEST_CASE("P25 non-authoritative packet admission requires a matching permit", "[p25][host][control][net][e2e][acl][non-authoritative]")
{
    const uint16_t hostPort = reserveLoopbackPort();
    const uint16_t senderPort = reserveLoopbackPort();
    REQUIRE(hostPort != 0U);
    REQUIRE(senderPort != 0U);
    REQUIRE(hostPort != senderPort);

    const uint32_t hostPeerId = 6015U;
    const uint32_t unpermittedStream = 0x500401U;
    const uint32_t mismatchedStream = 0x500402U;
    const uint32_t permittedStream = 0x500403U;
    const uint32_t srcId = 5199083U;
    const uint32_t dstId = 212U;

    P25HostHarness harness(false, true, hostPort, hostPeerId, false, true);
    P25TestNetwork sender(senderPort, 6016U);
    harness.m_tidLookup.addEntry(admissionRule(dstId, {}));

    REQUIRE(harness.network() != nullptr);
    REQUIRE(harness.network()->activateLoopback("127.0.0.1", senderPort));
    REQUIRE(sender.activateLoopback("127.0.0.1", hostPort));

    REQUIRE(sender.sendP25LDU1Frame(hostPeerId, unpermittedStream, 900U, srcId, dstId));
    for (uint32_t i = 0U; i < 10U; i++)
        harness.network()->clock(1U);
    REQUIRE(harness.network()->rxP25StreamId() == 0U);

    harness.m_control->permittedTG(313U, false, false, 0U, false);
    REQUIRE(sender.sendP25LDU1Frame(hostPeerId, mismatchedStream, 901U, srcId, dstId));
    for (uint32_t i = 0U; i < 10U; i++)
        harness.network()->clock(1U);
    REQUIRE(harness.network()->rxP25StreamId() == 0U);

    harness.m_control->permittedTG(dstId, false, false, 0U, false);
    REQUIRE(sender.sendP25LDU1Frame(hostPeerId, permittedStream, 902U, srcId, dstId));
    REQUIRE(sender.sendP25LDU2Frame(hostPeerId, permittedStream, 903U, srcId, dstId));
    for (uint32_t i = 0U; i < 50U; i++) {
        sender.clock(1U);
        harness.network()->clock(1U);
        harness.m_control->clock();
        if (HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO)
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
    REQUIRE(harness.network()->rxP25StreamId() == permittedStream);
}

TEST_CASE("P25 non-authoritative packet admission passes network PDUs to the data handler", "[p25][host][control][net][e2e][acl][non-authoritative][pdu]")
{
    const uint16_t hostPort = reserveLoopbackPort();
    const uint16_t senderPort = reserveLoopbackPort();
    REQUIRE(hostPort != 0U);
    REQUIRE(senderPort != 0U);
    REQUIRE(hostPort != senderPort);

    const uint32_t hostPeerId = 6017U;
    const uint32_t pduStream = 0x500501U;
    const uint32_t llId = 9051U;

    // PDU network messages carry the PDU length where other DUIDs carry the dstId,
    // so pick a length that can never match the permitted LLID
    const uint32_t pduLength = 25U;
    REQUIRE(pduLength != llId);

    P25HostHarness harness(false, true, hostPort, hostPeerId, false, true);
    P25TestNetwork sender(senderPort, 6018U);
    HostTestHooks::p25SetSNDCPSupport(*harness.m_control, true);

    REQUIRE(harness.network() != nullptr);
    REQUIRE(harness.network()->activateLoopback("127.0.0.1", senderPort));
    REQUIRE(sender.activateLoopback("127.0.0.1", hostPort));

    harness.m_control->permittedTG(llId, true);
    REQUIRE(HostTestHooks::p25PermittedData(*harness.m_control));

    REQUIRE(sender.sendP25PDUFrame(hostPeerId, pduStream, 1000U, pduLength));
    for (uint32_t i = 0U; i < 50U; i++) {
        sender.clock(1U);
        harness.network()->clock(1U);
        if (harness.network()->rxP25StreamId() == pduStream)
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    REQUIRE(harness.network()->rxP25StreamId() == pduStream);
}

TEST_CASE("P25 host network terminator clears active network voice state", "[p25][host][control]")
{
    P25HostHarness harness;
    harness.startNetworkVoiceCall();

    p25::lc::LC control;
    control.setLCO(p25::defines::LCO::GROUP);
    control.setSrcId(1001U);
    control.setDstId(2001U);

    REQUIRE(HostTestHooks::p25TerminateNetCall(*harness.m_control, control));
    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE(HostTestHooks::p25TailOnIdle(*harness.m_control));
    REQUIRE_FALSE(HostTestHooks::p25NetworkWatchdog(*harness.m_control).isRunning());
}

TEST_CASE("P25 non-authoritative unpermit clears active network state", "[p25][host][control]")
{
    P25HostHarness harness(false);
    harness.m_control->permittedTG(2001U);
    harness.startNetworkVoiceCall();

    harness.m_control->permittedTG(0U);

    REQUIRE(HostTestHooks::p25PermittedDstId(*harness.m_control) == 0U);
    REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_IDLE);
    REQUIRE_FALSE(HostTestHooks::p25NetworkWatchdog(*harness.m_control).isRunning());
}

/**
 * @brief Drains every queued RF frame and counts the TDU frames among them.
 * @param control P25 control instance.
 * @param[out] tduCount Number of drained TDU frames.
 * @returns uint32_t Total number of drained frames.
 */
uint32_t drainRFFrames(p25::Control& control, uint32_t& tduCount)
{
    uint8_t frame[p25::defines::P25_PDU_FRAME_LENGTH_BYTES + 2U] = { 0U };
    uint32_t total = 0U;
    tduCount = 0U;

    uint32_t len = 0U;
    while ((len = control.getFrame(frame)) > 0U) {
        total++;
        if (len == p25::defines::P25_TDU_FRAME_LENGTH_BYTES + 2U && frame[0U] == modem::TAG_EOT)
            tduCount++;
    }

    return total;
}

TEST_CASE("P25 non-authoritative SNDCP data permit keys an idle data channel", "[p25][host][control][sndcp][data-channel]")
{
    P25HostHarness harness(false, false, 0U, 1U, false, false, true);
    HostTestHooks::p25SetSNDCPSupport(*harness.m_control, true);

    harness.m_control->permittedTG(9051U, true);
    REQUIRE(HostTestHooks::p25PermittedData(*harness.m_control));

    uint32_t tduCount = 0U;
    drainRFFrames(*harness.m_control, tduCount);

    // first keep-alive tick on an idle channel emits one outbound TDU
    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
    REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 1U);
    REQUIRE(tduCount == 1U);

    // the channel stays keyed on every following tick while the permit is held
    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
    REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 1U);
    REQUIRE(tduCount == 1U);
}

TEST_CASE("P25 SNDCP data channel keep-alive does not stack behind queued frames", "[p25][host][control][sndcp][data-channel]")
{
    P25HostHarness harness(false, false, 0U, 1U, false, false, true);
    HostTestHooks::p25SetSNDCPSupport(*harness.m_control, true);
    harness.m_control->permittedTG(9051U, true);

    uint32_t tduCount = 0U;
    drainRFFrames(*harness.m_control, tduCount);

    // leave the first keep-alive TDU in the queue; later ticks must not add more
    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
    REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 1U);
}

TEST_CASE("P25 SNDCP data channel keep-alive yields to RF traffic", "[p25][host][control][sndcp][data-channel]")
{
    P25HostHarness harness(false, false, 0U, 1U, false, false, true);
    HostTestHooks::p25SetSNDCPSupport(*harness.m_control, true);
    harness.m_control->permittedTG(9051U, true);

    uint32_t tduCount = 0U;
    drainRFFrames(*harness.m_control, tduCount);

    HostTestHooks::p25SetRFCall(*harness.m_control, 9051U, 9051U);
    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
    REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 0U);
}

TEST_CASE("P25 SNDCP data channel keep-alive ends for the rest of the grant once the SU transmits", "[p25][host][control][sndcp][data-channel]")
{
    P25HostHarness harness(false, false, 0U, 1U, false, false, true);
    HostTestHooks::p25SetSNDCPSupport(*harness.m_control, true);
    harness.m_control->permittedTG(9051U, true);

    uint32_t tduCount = 0U;
    drainRFFrames(*harness.m_control, tduCount);

    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
    REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 1U);

    // the SU keys up on the grant
    HostTestHooks::p25SetRFCall(*harness.m_control, 9051U, 9051U);
    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
    REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 0U);

    // after the SU unkeys the channel stays unkeyed while the grant is still held
    HostTestHooks::p25ClearRFCall(*harness.m_control);
    for (uint32_t i = 0U; i < 10U; i++) {
        HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
        REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 0U);
    }
    REQUIRE(HostTestHooks::p25PermittedData(*harness.m_control));

    // a new data grant keys the idle channel again
    harness.m_control->permittedTG(0U, false);
    drainRFFrames(*harness.m_control, tduCount);
    harness.m_control->permittedTG(9051U, true);
    drainRFFrames(*harness.m_control, tduCount);
    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
    REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 1U);
    REQUIRE(tduCount == 1U);
}

TEST_CASE("P25 SNDCP data channel keep-alive does not fill the native-modem PDU pacing guard", "[p25][host][control][sndcp][data-channel]")
{
    P25HostHarness harness(false, false, 0U, 1U, false, false, true);
    HostTestHooks::p25SetSNDCPSupport(*harness.m_control, true);
    harness.m_control->permittedTG(9051U, true);

    uint32_t tduCount = 0U;
    drainRFFrames(*harness.m_control, tduCount);

    // a PDU was just transmitted (or is held); the guard must elapse on its own
    HostTestHooks::p25SetRFPDUPacing(*harness.m_control, 500U);
    for (uint32_t i = 0U; i < 5U; i++) {
        HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
        REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 0U);
    }

    // once the guard has elapsed the idle channel is kept keyed again
    HostTestHooks::p25SetRFPDUPacing(*harness.m_control, 0U);
    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
    REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 1U);
    REQUIRE(tduCount == 1U);
}

TEST_CASE("P25 SNDCP data channel keep-alive stops when the control channel releases the grant", "[p25][host][control][sndcp][data-channel]")
{
    P25HostHarness harness(false, false, 0U, 1U, false, false, true);
    HostTestHooks::p25SetSNDCPSupport(*harness.m_control, true);
    harness.m_control->permittedTG(9051U, true);

    harness.m_control->permittedTG(0U);
    REQUIRE_FALSE(HostTestHooks::p25PermittedData(*harness.m_control));

    uint32_t tduCount = 0U;
    drainRFFrames(*harness.m_control, tduCount);

    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
    REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 0U);
}

TEST_CASE("P25 SNDCP data channel permit hold expires without a control channel release", "[p25][host][control][sndcp][data-channel]")
{
    P25HostHarness harness(false, false, 0U, 1U, false, false, true);
    HostTestHooks::p25SetSNDCPSupport(*harness.m_control, true);
    harness.m_control->permittedTG(9051U, true);

    uint32_t tduCount = 0U;
    drainRFFrames(*harness.m_control, tduCount);

    // 30 second failsafe; one second past it the hold must release
    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 31000U);
    REQUIRE_FALSE(HostTestHooks::p25PermittedData(*harness.m_control));
    REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 0U);

    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
    REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 0U);
}

TEST_CASE("P25 repeated SNDCP data permit refreshes the permit hold", "[p25][host][control][sndcp][data-channel]")
{
    P25HostHarness harness(false, false, 0U, 1U, false, false, true);
    HostTestHooks::p25SetSNDCPSupport(*harness.m_control, true);

    harness.m_control->permittedTG(9051U, true);
    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 25000U);
    harness.m_control->permittedTG(9051U, true);
    HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 25000U);

    REQUIRE(HostTestHooks::p25PermittedData(*harness.m_control));
}

TEST_CASE("P25 voice permits and authoritative hosts never key a data channel keep-alive", "[p25][host][control][sndcp][data-channel]")
{
    uint32_t tduCount = 0U;

    SECTION("voice permit")
    {
        P25HostHarness harness(false, false, 0U, 1U, false, false, true);
        HostTestHooks::p25SetSNDCPSupport(*harness.m_control, true);
        harness.m_control->permittedTG(2001U);
        drainRFFrames(*harness.m_control, tduCount);

        HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
        REQUIRE_FALSE(HostTestHooks::p25PermittedData(*harness.m_control));
        REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 0U);
    }

    SECTION("SNDCP support disabled")
    {
        P25HostHarness harness(false, false, 0U, 1U, false, false, true);
        harness.m_control->permittedTG(9051U, true);
        drainRFFrames(*harness.m_control, tduCount);

        HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
        REQUIRE_FALSE(HostTestHooks::p25PermittedData(*harness.m_control));
        REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 0U);
    }

    SECTION("SNDCP support disabled while a data permit is held")
    {
        P25HostHarness harness(false, false, 0U, 1U, false, false, true);
        HostTestHooks::p25SetSNDCPSupport(*harness.m_control, true);
        harness.m_control->permittedTG(9051U, true);
        drainRFFrames(*harness.m_control, tduCount);
        REQUIRE(HostTestHooks::p25PermittedData(*harness.m_control));

        // the handler checks SNDCP support itself and does not rely on its caller
        HostTestHooks::p25SetSNDCPSupport(*harness.m_control, false);
        HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
        REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 0U);
    }

    SECTION("authoritative host")
    {
        P25HostHarness harness(true, false, 0U, 1U, false, false, true);
        HostTestHooks::p25SetSNDCPSupport(*harness.m_control, true);
        harness.m_control->permittedTG(9051U, true);
        drainRFFrames(*harness.m_control, tduCount);

        HostTestHooks::p25HandleDataChannelKeepAlive(*harness.m_control, 20U);
        REQUIRE_FALSE(HostTestHooks::p25PermittedData(*harness.m_control));
        REQUIRE(drainRFFrames(*harness.m_control, tduCount) == 0U);
    }
}

TEST_CASE("P25 telephone interconnect permit survives voice hang until explicitly released", "[p25][host][control][telephone]")
{
    P25HostHarness harness(false);
    harness.m_control->permittedTG(2001U, false, true);
    HostTestHooks::p25SetRFCall(*harness.m_control, 1001U, 2001U);

    HostTestHooks::p25RFTGHang(*harness.m_control).start();
    HostTestHooks::p25RFTGHang(*harness.m_control).clock(
        expireTimerTicks(HostTestHooks::p25RFTGHang(*harness.m_control)));
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_LISTENING);
    REQUIRE(HostTestHooks::p25PermittedDstId(*harness.m_control) == 2001U);

    harness.m_control->permittedTG(0U);
    REQUIRE(HostTestHooks::p25PermittedDstId(*harness.m_control) == 0U);
}

TEST_CASE("P25 ordinary permit is cleared when voice hang expires", "[p25][host][control][telephone]")
{
    P25HostHarness harness(false);
    harness.m_control->permittedTG(2001U);
    HostTestHooks::p25SetRFCall(*harness.m_control, 1001U, 2001U);

    HostTestHooks::p25RFTGHang(*harness.m_control).start();
    HostTestHooks::p25RFTGHang(*harness.m_control).clock(
        expireTimerTicks(HostTestHooks::p25RFTGHang(*harness.m_control)));
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_LISTENING);
    REQUIRE(HostTestHooks::p25PermittedDstId(*harness.m_control) == 0U);
}

TEST_CASE("P25 clearRFReject returns rejected RF state to listening", "[p25][host][control][rf]")
{
    P25HostHarness harness;
    HostTestHooks::p25SetRFRejected(*harness.m_control);

    harness.m_control->clearRFReject();

    REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_LISTENING);
}

TEST_CASE("P25 processFrame accepts calibration-based RF LDU1 frame", "[p25][host][rf]")
{
    P25HostHarness harness;
    harness.m_control->reset();

    uint8_t frame[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
    buildP25RFFrame(CAL_P25_LDU1_1K, frame);
    HostTestHooks::p25StampRFFrameNID(*harness.m_control, frame, p25::defines::DUID::LDU1);

    REQUIRE(harness.m_control->processFrame(frame, sizeof(frame)));
    REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_AUDIO);
    REQUIRE(harness.m_control->getLastSrcId() == 1U);
    REQUIRE(harness.m_control->getLastDstId() == 1U);
}

TEST_CASE("P25 RF voice enforces strapped talkgroup encryption",
    "[p25][host][control][rf][strapping]")
{
    constexpr uint32_t TALK_GROUP = 1U;

    SECTION("clear voice is rejected") {
        P25HostHarness harness;
        harness.m_tidLookup.addEntry(TALK_GROUP, 0U, true, false, false,
            lookups::TG_STRAPPING_STRAPPED);

        uint8_t frame[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
        buildP25RFFrame(CAL_P25_LDU1_1K, frame);
        HostTestHooks::p25StampRFFrameNID(*harness.m_control, frame, p25::defines::DUID::LDU1);

        CHECK_FALSE(harness.m_control->processFrame(frame, sizeof(frame)));
        CHECK(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_REJECTED);
    }

    SECTION("encrypted voice is accepted") {
        P25HostHarness harness;
        harness.m_tidLookup.addEntry(TALK_GROUP, 0U, true, false, false,
            lookups::TG_STRAPPING_STRAPPED);

        uint8_t frame[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
        buildP25RFFrame(CAL_P25_LDU1_1K, frame);
        p25::lc::LC control;
        REQUIRE(control.decodeLDU1(frame + 2U));
        control.setEncrypted(true);
        control.encodeLDU1(frame + 2U);
        HostTestHooks::p25StampRFFrameNID(*harness.m_control, frame, p25::defines::DUID::LDU1);

        CHECK(harness.m_control->processFrame(frame, sizeof(frame)));
        CHECK(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_AUDIO);
    }
}

TEST_CASE("P25 controller enforces TG admission without applying it to U2U", "[p25][host][control][rf][talkgroup-admission]")
{
    SECTION("restricted group traffic is rejected") {
        P25HostHarness harness(true, false, 0U, 1U, false, true);
        harness.m_tidLookup.addEntry(admissionRule(1U, { 2U }));

        uint8_t frame[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
        buildP25RFFrame(CAL_P25_LDU1_1K, frame);
        HostTestHooks::p25StampRFFrameNID(*harness.m_control, frame, p25::defines::DUID::LDU1);

        REQUIRE_FALSE(harness.m_control->processFrame(frame, sizeof(frame)));
        REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_REJECTED);
    }

    SECTION("admitted group traffic is accepted") {
        P25HostHarness harness(true, false, 0U, 1U, false, true);
        harness.m_tidLookup.addEntry(admissionRule(1U, { 1U }));

        uint8_t frame[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
        buildP25RFFrame(CAL_P25_LDU1_1K, frame);
        HostTestHooks::p25StampRFFrameNID(*harness.m_control, frame, p25::defines::DUID::LDU1);

        REQUIRE(harness.m_control->processFrame(frame, sizeof(frame)));
        REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_AUDIO);
    }

    SECTION("U2U grant bypasses talkgroup admission") {
        P25HostHarness harness(true, false, 0U, 1U, false, true);
        const uint32_t channelNo = 1U;
        harness.m_chLookup.setRFChData(channelNo, lookups::VoiceChData(1U, channelNo, "", 0U, ""));
        REQUIRE(harness.m_chLookup.initializeRFCh(channelNo));
        HostTestHooks::p25ConfigureU2U(*harness.m_control, false);
        HostTestHooks::p25RegisterUnit(*harness.m_control, 1001U);
        HostTestHooks::p25RegisterUnit(*harness.m_control, 2001U);

        uint8_t request[p25::defines::P25_TSBK_LENGTH_BYTES];
        buildUUVchRequest(1001U, 2001U, request);

        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, request));
        REQUIRE(HostTestHooks::p25IsU2UGranted(*harness.m_control, 1001U, 2001U));
    }
}

TEST_CASE("P25 processFrame accepts calibration-based RF LDU2 frame after LDU1", "[p25][host][rf]")
{
    P25HostHarness harness;
    harness.m_control->reset();

    uint8_t ldu1[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
    uint8_t ldu2[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
    buildP25RFFrame(CAL_P25_LDU1_1K, ldu1);
    buildP25RFFrame(CAL_P25_LDU2_1K, ldu2);
    HostTestHooks::p25StampRFFrameNID(*harness.m_control, ldu1, p25::defines::DUID::LDU1);
    HostTestHooks::p25StampRFFrameNID(*harness.m_control, ldu2, p25::defines::DUID::LDU2);

    REQUIRE(harness.m_control->processFrame(ldu1, sizeof(ldu1)));
    REQUIRE(harness.m_control->processFrame(ldu2, sizeof(ldu2)));
    REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_AUDIO);
    REQUIRE(harness.m_control->getLastSrcId() == 1U);
    REQUIRE(harness.m_control->getLastDstId() == 1U);
}

TEST_CASE("P25 RF loss accepts the next repeated LDU without decoding stale payload",
    "[p25][host][rf][loss]")
{
    const bool lastLDU2 = GENERATE(false, true);
    const bool stalePayload = GENERATE(false, true);
    P25HostHarness harness;
    harness.m_control->reset();

    uint8_t ldu1[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
    uint8_t ldu2[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
    buildP25RFFrame(CAL_P25_LDU1_1K, ldu1);
    buildP25RFFrame(CAL_P25_LDU2_1K, ldu2);
    HostTestHooks::p25StampRFFrameNID(*harness.m_control, ldu1, p25::defines::DUID::LDU1);
    HostTestHooks::p25StampRFFrameNID(*harness.m_control, ldu2, p25::defines::DUID::LDU2);
    // Complete late entry before checking the steady-state LDU sequence.
    REQUIRE(harness.m_control->processFrame(ldu1, sizeof(ldu1)));
    REQUIRE(harness.m_control->processFrame(ldu2, sizeof(ldu2)));
    if (!lastLDU2)
        REQUIRE(harness.m_control->processFrame(ldu1, sizeof(ldu1)));

    uint8_t* repeated = lastLDU2 ? ldu2 : ldu1;
    REQUIRE_FALSE(harness.m_control->processFrame(repeated, sizeof(ldu1)));

    uint8_t lost = modem::TAG_LOST;
    uint8_t stale[sizeof(ldu1)];
    ::memcpy(stale, repeated, sizeof(stale));
    stale[0U] = modem::TAG_LOST;
    // Only the tag belongs to the notification, even when old frame bytes remain.
    REQUIRE_FALSE(harness.m_control->processFrame(stalePayload ? stale : &lost, 1U));
    REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_AUDIO);
    REQUIRE(HostTestHooks::p25RFLossWatchdog(*harness.m_control).isRunning());
    REQUIRE(harness.m_control->getLastSrcId() == 1U);
    REQUIRE(harness.m_control->getLastDstId() == 1U);
    REQUIRE(harness.m_control->processFrame(repeated, sizeof(ldu1)));
    REQUIRE_FALSE(harness.m_control->processFrame(repeated, sizeof(ldu1)));
    REQUIRE(harness.m_control->processFrame(lastLDU2 ? ldu1 : ldu2, sizeof(ldu1)));
}

TEST_CASE("P25 RF loss notifications preserve watchdog and threshold cleanup",
    "[p25][host][rf][loss]")
{
    P25HostHarness harness;
    harness.m_control->reset();
    uint8_t lost = modem::TAG_LOST;
    REQUIRE_FALSE(harness.m_control->processFrame(&lost, 1U));
    REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_LISTENING);

    uint8_t frame[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
    buildP25RFFrame(CAL_P25_LDU1_1K, frame);
    HostTestHooks::p25StampRFFrameNID(*harness.m_control, frame, p25::defines::DUID::LDU1);
    REQUIRE(harness.m_control->processFrame(frame, sizeof(frame)));

    SECTION("watchdog expires after a loss") {
        REQUIRE_FALSE(harness.m_control->processFrame(&lost, 1U));
        Timer& watchdog = HostTestHooks::p25RFLossWatchdog(*harness.m_control);
        watchdog.clock(expireTimerTicks(watchdog));
        harness.m_control->clock();
    }
    SECTION("repeated loss reaches the configured threshold") {
        for (uint32_t i = 0U; i < p25::defines::DEFAULT_FRAME_LOSS_THRESHOLD + 2U &&
            HostTestHooks::p25RFState(*harness.m_control) == RS_RF_AUDIO; ++i)
            REQUIRE_FALSE(harness.m_control->processFrame(&lost, 1U));
    }
    REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_LISTENING);
    REQUIRE_FALSE(HostTestHooks::p25RFLossWatchdog(*harness.m_control).isRunning());
}

TEST_CASE("P25 processFrame rejects records shorter than the minimum RF frame",
    "[p25][host][rf][loss]")
{
    P25HostHarness harness;
    uint8_t frame[p25::defines::P25_TDU_FRAME_LENGTH_BYTES + 2U] = {};
    frame[0U] = modem::TAG_DATA;
    for (uint32_t len = 0U; len < sizeof(frame); ++len)
        REQUIRE_FALSE(harness.m_control->processFrame(frame, len));
    REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_LISTENING);
}

TEST_CASE("P25 rfTGHang expiry ends active RF call and returns to listening", "[p25][host][control][rf]")
{
    P25HostHarness harness;
    harness.m_control->reset();

    uint8_t ldu1[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
    buildP25RFFrame(CAL_P25_LDU1_1K, ldu1);
    HostTestHooks::p25StampRFFrameNID(*harness.m_control, ldu1, p25::defines::DUID::LDU1);

    REQUIRE(harness.m_control->processFrame(ldu1, sizeof(ldu1)));
    REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_AUDIO);

    HostTestHooks::p25RFTGHang(*harness.m_control).start();
    HostTestHooks::p25RFTGHang(*harness.m_control).clock(expireTimerTicks(HostTestHooks::p25RFTGHang(*harness.m_control)));
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_LISTENING);
    REQUIRE_FALSE(HostTestHooks::p25RFTGHang(*harness.m_control).isRunning());
    REQUIRE_FALSE(HostTestHooks::p25RFLossWatchdog(*harness.m_control).isRunning());
}

TEST_CASE("P25 rfTGHang zero fallback arms rfLossWatchdog and recovers RF state", "[p25][host][control][rf]")
{
    P25HostHarness harness;
    harness.m_control->reset();

    uint8_t ldu1[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
    uint8_t ldu2[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
    buildP25RFFrame(CAL_P25_LDU1_1K, ldu1);
    buildP25RFFrame(CAL_P25_LDU2_1K, ldu2);
    HostTestHooks::p25StampRFFrameNID(*harness.m_control, ldu1, p25::defines::DUID::LDU1);
    HostTestHooks::p25StampRFFrameNID(*harness.m_control, ldu2, p25::defines::DUID::LDU2);

    REQUIRE(harness.m_control->processFrame(ldu1, sizeof(ldu1)));
    REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_AUDIO);

    HostTestHooks::p25RFTGHang(*harness.m_control).setTimeout(0U);
    REQUIRE_FALSE(HostTestHooks::p25RFLossWatchdog(*harness.m_control).isRunning());

    REQUIRE(harness.m_control->processFrame(ldu2, sizeof(ldu2)));
    REQUIRE(HostTestHooks::p25RFLossWatchdog(*harness.m_control).isRunning());

    HostTestHooks::p25RFLossWatchdog(*harness.m_control).clock(expireTimerTicks(HostTestHooks::p25RFLossWatchdog(*harness.m_control)));
    harness.m_control->clock();

    REQUIRE(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_LISTENING);
    REQUIRE_FALSE(HostTestHooks::p25RFLossWatchdog(*harness.m_control).isRunning());
}

TEST_CASE("P25 grant authority follows configuration and FNE availability",
    "[p25][host][control][grant-authority]")
{
    P25HostHarness delegated(false, true);
    REQUIRE(delegated.m_control->isGrantAuthoritative());

    delegated.network()->activateForTest();
    REQUIRE_FALSE(delegated.m_control->isGrantAuthoritative());

    P25HostHarness local(true, true);
    local.network()->activateForTest();
    REQUIRE(local.m_control->isGrantAuthoritative());
}

TEST_CASE("P25 response data block is copied from behind the response header", "[p25][host][pdu][response]")
{
    using namespace p25::defines;

    // preamble, header block, then the response data block (e.g. selective retry flags)
    std::vector<uint8_t> rfPDU(P25_PDU_FRAME_LENGTH_BYTES + 2U, 0x00U);

    uint8_t expected[P25_PDU_FEC_LENGTH_BYTES];
    for (uint32_t i = 0U; i < P25_PDU_FEC_LENGTH_BYTES; i++)
        expected[i] = uint8_t(0xA5U ^ (i * 7U));
    // the last octet only carries the bits that fit in the encoded block
    const uint32_t tailBits = P25_PDU_FEC_LENGTH_BITS % 8U;
    if (tailBits != 0U)
        expected[P25_PDU_FEC_LENGTH_BYTES - 1U] &= uint8_t(0xFFU << (8U - tailBits));

    Utils::setBitRange(expected, rfPDU.data(), P25_PREAMBLE_LENGTH_BITS + P25_PDU_FEC_LENGTH_BITS, P25_PDU_FEC_LENGTH_BITS);

    const uint32_t completeBits = P25_PREAMBLE_LENGTH_BITS + (2U * P25_PDU_FEC_LENGTH_BITS);

    uint8_t block[P25_PDU_FEC_LENGTH_BYTES];
    REQUIRE(HostTestHooks::p25ResponseDataBlock(rfPDU.data(), completeBits, block));
    CHECK(::memcmp(block, expected, P25_PDU_FEC_LENGTH_BYTES) == 0);

    // a response whose data block has not been received yet must not be forwarded as one
    CHECK_FALSE(HostTestHooks::p25ResponseDataBlock(rfPDU.data(), completeBits - 1U, block));
    CHECK_FALSE(HostTestHooks::p25ResponseDataBlock(rfPDU.data(), P25_PREAMBLE_LENGTH_BITS + P25_PDU_FEC_LENGTH_BITS, block));
}

TEST_CASE("P25 frame types wait for their complete variable-length modem space", "[p25][host][control][queue][pacing]")
{
    using namespace p25::defines;

    struct FrameLengthCase {
        const char* name;
        uint32_t length;
    };

    const uint32_t minimumPDUBytes =
        ((P25_PREAMBLE_LENGTH_BITS + P25_PDU_FEC_LENGTH_BITS + 7U) / 8U) + 2U;
    const FrameLengthCase cases[] = {
        { "TDU", P25_TDU_FRAME_LENGTH_BYTES + 2U },
        { "null control fill", 25U + 2U },
        { "TSDU", P25_TSDU_FRAME_LENGTH_BYTES + 2U },
        { "TDULC", P25_TDULC_FRAME_LENGTH_BYTES + 2U },
        { "double TSDU", P25_TSDU_DOUBLE_FRAME_LENGTH_BYTES + 2U },
        { "triple TSDU", P25_TSDU_TRIPLE_FRAME_LENGTH_BYTES + 2U },
        { "HDU", P25_HDU_FRAME_LENGTH_BYTES + 2U },
        { "LDU1 or LDU2", P25_LDU_FRAME_LENGTH_BYTES + 2U },
        { "minimum PDU", minimumPDUBytes },
        { "last short modem frame", 251U },
        { "first long modem frame", 252U },
        { "last 8-bit length", 255U },
        { "first length above 255", 256U },
        { "14-block confirmed PDU", 395U },
        { "maximum PDU", P25_PDU_FRAME_LENGTH_BYTES + 2U }
    };

    for (const FrameLengthCase& testCase : cases) {
        DYNAMIC_SECTION(testCase.name << " (" << testCase.length << " bytes)") {
            P25HostHarness harness(false, false, 0U, 1U, false, false, true);
            HostTestHooks::modemSetProtocolVersion(harness.m_modem, 4U);

            std::vector<uint8_t> frame(testCase.length, 0U);
            frame[0U] = modem::TAG_DATA;
            for (uint32_t i = 2U; i < testCase.length; i++)
                frame[i] = (uint8_t)i;

            REQUIRE(HostTestHooks::p25AddFrame(*harness.m_control, frame.data(), testCase.length));

            HostTestHooks::modemSetP25Space(harness.m_modem, testCase.length - 1U);
            uint32_t nextLen = harness.m_control->peekFrameLength();
            REQUIRE(nextLen == testCase.length);
            REQUIRE_FALSE(harness.m_modem.hasP25Space(nextLen));
            REQUIRE_FALSE(harness.m_modem.writeP25Frame(frame.data(), testCase.length));
            CHECK(harness.m_control->peekFrameLength() == testCase.length);

            HostTestHooks::modemSetP25Space(harness.m_modem, testCase.length);
            nextLen = harness.m_control->peekFrameLength();
            REQUIRE(nextLen == testCase.length);
            REQUIRE(harness.m_modem.hasP25Space(nextLen));

            std::vector<uint8_t> out(P25_PDU_FRAME_LENGTH_BYTES + 2U, 0U);
            REQUIRE(harness.m_control->getFrame(out.data()) == testCase.length);
            REQUIRE(::memcmp(out.data(), frame.data(), testCase.length) == 0);
            REQUIRE(harness.m_modem.writeP25Frame(out.data(), testCase.length));
            CHECK(harness.m_modem.getP25Space() == 0U);
            CHECK(harness.m_control->peekFrameLength() == 0U);
        }
    }
}

TEST_CASE("P25 roaming configuration rejects invalid settings", "[p25][host][roaming][config]")
{
    P25HostHarness harness;
    const TSBKSiteDataGuard siteDataGuard;
    HostTestHooks::p25SetSiteData(*harness.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));

    CHECK_FALSE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, {}, 0U, 0U));
    CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->poolStart() == 0U);
    CHECK_FALSE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, {}, 200U, 100U));
    CHECK_FALSE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, { 0x001U }, 9000000U, 9000010U));
    CHECK_FALSE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, { 0x1000U }, 9000000U, 9000010U));
    CHECK(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, { 0x002U }, 9000000U, 9000010U));
    CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->poolStart() != 0U);
    CHECK(HostTestHooks::p25ConfigureRoaming(*harness.m_control, false, {}, 0U, 0U));
    CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->poolStart() == 0U);
}

TEST_CASE("P25 control channel host always offers its identity to the FNE and offers roaming only when it is in effect", "[p25][host][roaming][config]")
{
    const TSBKSiteDataGuard siteDataGuard;
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    P25HostHarness harness(true, true, localPort);
    HostTestHooks::p25SetSiteData(*harness.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));

    SECTION("Rejected_Configuration_Offers_Identity_Without_Roaming") {
        CHECK_FALSE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, {}, 9000010U, 9000000U));
        CHECK(harness.network()->offersRoamingIdentity());
        CHECK_FALSE(harness.network()->offersRoaming());
        CHECK_FALSE(harness.network()->hasRoamingCallback());
    }

    SECTION("Disabled_Roaming_Keeps_Identity_Without_Roaming") {
        REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, {}, 9000000U, 9000010U));
        CHECK(harness.network()->offersRoamingIdentity());
        CHECK(harness.network()->offersRoaming());
        REQUIRE(harness.network()->hasRoamingCallback());
        REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, false, {}, 0U, 0U));
        CHECK(harness.network()->offersRoamingIdentity());
        CHECK_FALSE(harness.network()->offersRoaming());
        CHECK_FALSE(harness.network()->hasRoamingCallback());
    }

    SECTION("Host_Without_Control_Channel_Offers_No_Identity") {
        // conventional, DVRS and voice channel hosts are never subject to the FNE identity check
        REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, false, {}, 0U, 0U, false));
        CHECK_FALSE(harness.network()->offersRoamingIdentity());
        CHECK_FALSE(harness.network()->offersRoaming());
        CHECK_FALSE(harness.network()->hasRoamingCallback());

        // a withdrawn control channel withdraws the identity
        REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, false, {}, 0U, 0U, true));
        REQUIRE(harness.network()->offersRoamingIdentity());
        REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, false, {}, 0U, 0U, false));
        CHECK_FALSE(harness.network()->offersRoamingIdentity());
    }
}

TEST_CASE("P25 roaming registration outcomes", "[p25][host][roaming][registration]")
{
    const TSBKSiteDataGuard siteDataGuard;
    // duplex is required so single-block TSDUs are queued for getFrame() rather than written directly to the modem
    P25HostHarness harness(true, false, 0U, 1U, false, false, true);
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    uint8_t rsp[p25::defines::P25_TSBK_LENGTH_BYTES];
    bool pduSeen = false;

    SECTION("Home_SU_Accepted_With_Unit_ID_As_WUID") {
        prepareRoaming(harness, true, {});
        buildUnitRegRequest(0xBB800U, 0x001U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_U_REG, rsp, pduSeen));
        CHECK(((rsp[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::ACCEPT);
        CHECK(getUint24(rsp, 7U) == 1001U);
        CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));
    }

    SECTION("Home_Unit_ID_In_Pool_Refused") {
        prepareRoaming(harness, true, {});
        buildUnitRegRequest(0xBB800U, 0x001U, 9000005U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_U_REG, rsp, pduSeen));
        CHECK(((rsp[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::REFUSED);
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, 9000005U));
    }

    SECTION("Foreign_WACN_Unverified_REG_FAIL_With_Extended_Format") {
        // an SU of another WACN is a roamer like one of another system of this WACN: no home is reachable without a
        //  network, and roamingAllowUnverified admits it locally, answered in the extended format
        prepareRoaming(harness, true, {});
        buildUnitRegRequest(0x12345U, 0x001U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        p25::data::DataHeader header;
        uint8_t userData[p25::defines::P25_MAX_PDU_BLOCKS * p25::defines::P25_PDU_CONFIRMED_LENGTH_BYTES + 2U];
        ::memset(userData, 0x00U, sizeof(userData));
        REQUIRE(drainForPDU(*harness.m_control, header, userData));

        // extended U_REG_RSP (TIA-102.AABC-E Figure 6.2.21-2) addressed to the foreign SUID: header octets 8-9
        // WACN ID (b19-b4); data octet 0 WACN ID (b3-b0) and System ID (b11-b8), octet 1 System ID (b7-b0),
        // octets 2-4 Source ID, octet 5 RV, octets 6-7 reserved; the Source Address is header octets 3-5 (LLID)
        CHECK(header.getFormat() == p25::defines::PDUFormatType::AMBT);
        CHECK(header.getOutbound());
        CHECK(header.getBlocksToFollow() == 1U);
        CHECK(header.getAMBTOpcode() == p25::defines::TSBKO::IOSP_U_REG);
        CHECK(header.getAMBTField8() == 0x12U);
        CHECK(header.getAMBTField9() == 0x34U);
        CHECK(header.getLLId() == 9000000U);                                        // Source Address (assigned WUID)
        const uint8_t expected[8U] = { 0x50U, 0x01U, 0x00U, 0x03U, 0xE9U, 0x01U, 0x00U, 0x00U };   // RV %01 REG_FAIL
        for (uint32_t i = 0U; i < 8U; i++) {
            INFO("data octet " << i);
            CHECK(userData[i] == expected[i]);
        }
        CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, 9000000U));
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));
    }

    SECTION("Foreign_WACN_Denied_With_Extended_Format_When_Home_Unreachable") {
        // without roamingAllowUnverified an unreachable home of another WACN is denied, exactly as one of this WACN
        prepareRoaming(harness, true, {}, 9000010U, false);
        buildUnitRegRequest(0x12345U, 0x001U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        p25::data::DataHeader header;
        uint8_t userData[p25::defines::P25_MAX_PDU_BLOCKS * p25::defines::P25_PDU_CONFIRMED_LENGTH_BYTES + 2U];
        ::memset(userData, 0x00U, sizeof(userData));
        REQUIRE(drainForPDU(*harness.m_control, header, userData));

        CHECK(header.getAMBTOpcode() == p25::defines::TSBKO::IOSP_U_REG);
        CHECK(header.getAMBTField8() == 0x12U);
        CHECK(header.getAMBTField9() == 0x34U);
        CHECK(header.getLLId() == 0x000000U);                                       // Source Address ("No one")
        const uint8_t expected[8U] = { 0x50U, 0x01U, 0x00U, 0x03U, 0xE9U, 0x02U, 0x00U, 0x00U };   // RV %10 REG_DENY
        for (uint32_t i = 0U; i < 8U; i++) {
            INFO("data octet " << i);
            CHECK(userData[i] == expected[i]);
        }
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);
    }

    SECTION("System_ID_Not_Listed_Denied") {
        prepareRoaming(harness, true, { 0x003U });
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_U_REG, rsp, pduSeen));
        CHECK(((rsp[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);
    }

    SECTION("Roaming_Unverified_REG_FAIL_With_Pool_WUID_And_Home_System_ID") {
        // no home system is reachable without a network; roamingAllowUnverified admits the SU locally
        prepareRoaming(harness, true, {});
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_U_REG, rsp, pduSeen));
        CHECK(((rsp[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::FAIL);
        CHECK(((((uint32_t)rsp[2U] & 0x0FU) << 8) | rsp[3U]) == 0x002U);
        CHECK(getUint24(rsp, 4U) == 1001U);
        CHECK(getUint24(rsp, 7U) == 9000000U);
        CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, 9000000U));
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));

        // re-registration retains the WUID
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_U_REG, rsp, pduSeen));
        CHECK(getUint24(rsp, 7U) == 9000000U);
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 1U);
    }

    SECTION("Roaming_Ignores_LLA_Requirement") {
        prepareRoaming(harness, true, {});
        HostTestHooks::p25SetRequireLLAForReg(*harness.m_control, true);
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_U_REG, rsp, pduSeen));
        CHECK(((rsp[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::FAIL);
        CHECK_FALSE(pduSeen);                                                       // no AUTH_DMD (AMBT)
    }

    SECTION("Roaming_Admitted_For_Listed_System_ID") {
        prepareRoaming(harness, true, { 0x003U, 0x002U });
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_U_REG, rsp, pduSeen));
        CHECK(((rsp[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::FAIL);
        CHECK(getUint24(rsp, 7U) == 9000000U);
    }

    SECTION("System_ID_Zero_Denied") {
        prepareRoaming(harness, true, {});
        buildUnitRegRequest(0xBB800U, 0x000U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_U_REG, rsp, pduSeen));
        CHECK(((rsp[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);
        CHECK(getUint24(rsp, 7U) == 0U);
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);
    }

    SECTION("Pool_Exhaustion_Denied") {
        prepareRoaming(harness, true, {}, 9000000U);
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_U_REG, rsp, pduSeen));
        buildUnitRegRequest(0xBB800U, 0x002U, 1002U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_U_REG, rsp, pduSeen));
        CHECK(((rsp[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);
        CHECK(getUint24(rsp, 7U) == 0U);
    }
}

TEST_CASE("P25 roamer services are served locally or denied when roaming is not negotiated", "[p25][host][roaming][services]")
{
    const TSBKSiteDataGuard siteDataGuard;
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    // duplex is required so single-block TSDUs are queued for getFrame() rather than written directly to the modem
    P25HostHarness harness(true, true, localPort, 1U, false, false, true);
    harness.network()->activateForTest();
    prepareRoaming(harness, true, {});

    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    uint8_t rsp[p25::defines::P25_TSBK_LENGTH_BYTES];
    bool pduSeen = false;

    // register a roaming SU; it receives WUID 9000000
    buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_U_REG, rsp, pduSeen));
    REQUIRE(getUint24(rsp, 7U) == 9000000U);
    const uint32_t tsduBefore = harness.network()->tsduWriteCount();

    SECTION("Group_Affiliation_Local_Only") {
        // a group of this system; one of the roamer's home system is registered with its group home instead
        buildGroupAffRequest(9000000U, 0x001U, 2001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_GRP_AFF, rsp, pduSeen));
        // GRP_AFF_RSP (TIA-102.AABC-D 6.2.8): octet 2 bits 1-0 Group Affiliation Value, octets 5-6 Group Address,
        // octets 7-9 Target Address
        CHECK((rsp[2U] & 0x03U) == p25::defines::ResponseCode::ACCEPT);
        CHECK((((uint32_t)rsp[5U] << 8) | rsp[6U]) == 2001U);
        CHECK(getUint24(rsp, 7U) == 9000000U);
        CHECK(harness.network()->tsduWriteCount() == tsduBefore);
    }

    SECTION("Radio_Monitor_Request_Denied_Unsupported") {
        // an inbound IOSP_RAD_MON is a request, so it is denied like the other unit-addressed services
        ::memset(raw, 0x00U, sizeof(raw));
        raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_RAD_MON;
        raw[1U] = p25::defines::MFG_STANDARD;
        SET_UINT24(1002U, raw, 4U);
        SET_UINT24(9000000U, raw, 7U);
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::OSP_DENY_RSP, rsp, pduSeen));
        CHECK(rsp[3U] == p25::defines::ReasonCode::DENY_SYS_UNSUPPORTED_SVC);
        CHECK(harness.network()->tsduWriteCount() == tsduBefore);
    }

    SECTION("Unassigned_Pool_WUID_Commanded_To_Register") {
        buildUUVchRequest(9000005U, 1002U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        CHECK(drainForTSBK(*harness.m_control, p25::defines::TSBKO::OSP_U_REG_CMD, rsp, pduSeen));
    }
}

/**
 * @brief Registers an SU by U_REG_REQ and returns the Source Address from the response.
 * @param harness Harness to drive.
 * @param netId SUID WACN ID.
 * @param sysId SUID System ID.
 * @param unitId SUID Unit ID.
 * @returns uint32_t Assigned WUID (the Unit ID for a Home SU, a pool WUID for a roaming SU).
 */
static uint32_t registerUnit(P25HostHarness& harness, uint32_t netId, uint32_t sysId, uint32_t unitId)
{
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    uint8_t rsp[p25::defines::P25_TSBK_LENGTH_BYTES];
    bool pduSeen = false;

    buildUnitRegRequest(netId, sysId, unitId, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_U_REG, rsp, pduSeen));
    // a Home SU is accepted; a roaming SU with no reachable home is admitted unverified (REG_FAIL)
    const uint8_t response = (rsp[2U] >> 4) & 0x03U;
    REQUIRE((response == p25::defines::ResponseCode::ACCEPT || response == p25::defines::ResponseCode::FAIL));
    return getUint24(rsp, 7U);
}

TEST_CASE("P25 PDU-borne data requests from a roaming WUID are not served locally", "[p25][host][roaming][data]")
{
    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareRoaming(harness, true, {});
    HostTestHooks::p25SetSNDCPSupport(*harness.m_control, true);

    SECTION("SNDCP_Context_Activation_Creates_No_State") {
        uint8_t userData[p25::defines::P25_PDU_CONFIRMED_LENGTH_BYTES];
        ::memset(userData, 0x00U, sizeof(userData));
        p25::sndcp::SNDCPCtxActRequest request;
        request.setNSAPI(1U);
        request.setNAT(p25::defines::SNDCPNAT::IPV4_DYN_ADDR);
        request.encode(userData);

        p25::data::DataHeader header;
        header.setFormat(p25::defines::PDUFormatType::CONFIRMED);
        header.setSAP(p25::defines::PDUSAP::SNDCP_CTRL_DATA);

        header.setLLId(9000000U);
        CHECK_FALSE(HostTestHooks::p25ProcessSNDCPControl(*harness.m_control, header, userData, sizeof(userData)));
        CHECK_FALSE(HostTestHooks::p25IsSNDCPInitialized(*harness.m_control, 9000000U));

        // a Home SU is unaffected
        header.setLLId(1001U);
        CHECK(HostTestHooks::p25ProcessSNDCPControl(*harness.m_control, header, userData, sizeof(userData)));
        CHECK(HostTestHooks::p25IsSNDCPInitialized(*harness.m_control, 1001U));
    }

    SECTION("Conventional_Data_Registration_Not_Forwarded") {
        // CONNECT registration: octet 0 type (b7-b4), octets 1-3 LLID, octets 8-11 IPv4 address
        uint8_t userData[p25::data::ConventionalRegistration::LENGTH];
        ::memset(userData, 0x00U, sizeof(userData));
        userData[0U] = (uint8_t)(p25::defines::PDURegType::CONNECT << 4);

        p25::data::DataHeader header;
        header.setFormat(p25::defines::PDUFormatType::CONFIRMED);
        header.setSAP(p25::defines::PDUSAP::CONV_DATA_REG);

        SET_UINT24(9000000U, userData, 1U);
        header.setLLId(9000000U);
        CHECK_FALSE(HostTestHooks::p25ProcessConvDataReg(*harness.m_control, header, false, userData, sizeof(userData)));

        // a Home SU is unaffected
        SET_UINT24(1001U, userData, 1U);
        header.setLLId(1001U);
        CHECK(HostTestHooks::p25ProcessConvDataReg(*harness.m_control, header, false, userData, sizeof(userData)));
    }
}

TEST_CASE("P25 periodic network announcements never carry roaming WUIDs", "[p25][host][roaming][announce]")
{
    const TSBKSiteDataGuard siteDataGuard;
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    P25HostHarness harness(true, true, localPort, 1U, false, false, true);
    harness.network()->activateForTest();
    prepareRoaming(harness, true, {});

    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
    const uint32_t wuid = registerUnit(harness, 0xBB800U, 0x002U, 1002U);
    REQUIRE(wuid == 9000000U);

    buildGroupAffRequest(1001U, 0x001U, 2001U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    buildGroupAffRequest(wuid, 0x001U, 2001U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    drainTSBKs(*harness.m_control);

    // the adjacent site update timer (75 s) drives the bulk registration and affiliation announcements
    const uint32_t bulkBefore = harness.network()->bulkAnnounceCount();
    HostTestHooks::p25ClockSiteData(*harness.m_control, 76000U);
    REQUIRE(harness.network()->bulkAnnounceCount() > bulkBefore);

    const std::vector<uint32_t>& ids = harness.network()->announcedIds();
    CHECK(std::find(ids.begin(), ids.end(), 1001U) != ids.end());
    for (uint32_t id : ids) {
        CHECK_FALSE(HostTestHooks::p25WuidLookup(*harness.m_control)->isPoolWuid(id));
    }
}

TEST_CASE("P25 host tags its unit registration and deregistration announcements as P25", "[p25][host][announce]")
{
    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareRoaming(harness, true, {});

    // a Home SU registering here (U_REG_REQ) is announced with the P25 protocol tag (FNE home-site release trigger)
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
    REQUIRE(harness.network()->unitRegProtocols().size() == 1U);
    CHECK(harness.network()->unitRegProtocols()[0U] == network::NET_SUBFUNC::PROTOCOL_SUBFUNC_P25);

    HostTestHooks::p25UnitDereg(*harness.m_control, 1001U, false);
    REQUIRE(harness.network()->unitDeregProtocols().size() == 1U);
    CHECK(harness.network()->unitDeregProtocols()[0U] == network::NET_SUBFUNC::PROTOCOL_SUBFUNC_P25);
}

TEST_CASE("P25 roaming de-registration releases the WUID without RID ACL processing", "[p25][host][roaming][dereg]")
{
    const TSBKSiteDataGuard siteDataGuard;
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    P25HostHarness harness(true, true, localPort, 1U, false, false, true, true);
    harness.m_ridLookup.addEntry(1001U, true, "home 1001");
    harness.network()->activateForTest();
    prepareRoaming(harness, true, {});
    HostTestHooks::p25SetInhibitUnauth(*harness.m_control, true);
    HostTestHooks::p25InstallUnitDeregCallback(*harness.m_control);

    // a Home SU and a roaming SU that share Unit ID 1001
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
    const uint32_t wuid = registerUnit(harness, 0xBB800U, 0x002U, 1001U);
    REQUIRE(wuid == 9000000U);
    p25::lookups::P25WuidLookup* lookup = HostTestHooks::p25WuidLookup(*harness.m_control);

    const uint32_t tsduBefore = harness.network()->tsduWriteCount();
    const size_t announcedBefore = harness.network()->announcedIds().size();
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    SECTION("SUID_Addressed_Request") {
        // U_DE_REG_REQ carries the SUID, not the WUID (TIA-102.AABC-D 6.1.17, 2.3.28)
        buildUnitDeregRequest(0xBB800U, 0x002U, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);

        const std::vector<uint8_t>* ack = findTSBK(tsbks, p25::defines::TSBKO::OSP_U_DEREG_ACK);
        REQUIRE(ack != nullptr);
        CHECK((*ack)[3U] == 0xBBU);                                                 // WACN ID (b19-b12)
        CHECK((*ack)[4U] == 0x80U);                                                 // WACN ID (b11-b4)
        CHECK((*ack)[5U] == 0x00U);                                                 // WACN ID (b3-b0), System ID (b11-b8)
        CHECK((*ack)[6U] == 0x02U);                                                 // System ID (b7-b0)
        CHECK(getUint24(ack->data(), 7U) == 1001U);                                 // Source ID

        const std::vector<uint8_t>* fneAck = findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP);
        REQUIRE(fneAck != nullptr);
        CHECK((*fneAck)[6U] == 0x02U);                                              // target SU System ID, not the site's

        CHECK(findTSBK(tsbks, p25::defines::TSBKO::OSP_DENY_RSP) == nullptr);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_EXT_FNCT) == nullptr);
        CHECK(lookup->count() == 0U);
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, wuid));
        CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));             // the Home SU is untouched
        CHECK(harness.network()->tsduWriteCount() == tsduBefore);
        CHECK(harness.network()->announcedIds().size() == announcedBefore);
    }

    SECTION("Home_SUID_With_Pool_Unit_ID_Ignored") {
        // a Home SUID naming a pool WUID is not the roaming SU's SUID; it must not release that SU's WUID
        buildUnitDeregRequest(0xBB800U, 0x001U, wuid, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);

        CHECK(findTSBK(tsbks, p25::defines::TSBKO::OSP_U_DEREG_ACK) == nullptr);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::OSP_DENY_RSP) == nullptr);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_EXT_FNCT) == nullptr);
        CHECK(lookup->count() == 1U);
        CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, wuid));
        CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));
        CHECK(harness.network()->tsduWriteCount() == tsduBefore);
        CHECK(harness.network()->announcedIds().size() == announcedBefore);
    }

    SECTION("Unregistered_Roaming_SUID_Ignored") {
        buildUnitDeregRequest(0xBB800U, 0x003U, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);

        CHECK(findTSBK(tsbks, p25::defines::TSBKO::OSP_U_DEREG_ACK) == nullptr);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::OSP_DENY_RSP) == nullptr);
        CHECK(lookup->count() == 1U);
        CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));
        CHECK(harness.network()->tsduWriteCount() == tsduBefore);
    }
}

TEST_CASE("P25 roaming WUID is released when its registration timer expires", "[p25][host][roaming][wuid][expiry]")
{
    const TSBKSiteDataGuard siteDataGuard;
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    P25HostHarness harness(true, true, localPort, 1U, false, false, true);
    harness.network()->activateForTest();
    prepareRoaming(harness, true, {});
    HostTestHooks::p25InstallUnitDeregCallback(*harness.m_control);
    HostTestHooks::p25SetUnitRegTimeout(*harness.m_control, 5U);

    const uint32_t wuid = registerUnit(harness, 0xBB800U, 0x002U, 1001U);
    REQUIRE(wuid == 9000000U);
    p25::lookups::P25WuidLookup* lookup = HostTestHooks::p25WuidLookup(*harness.m_control);
    REQUIRE(lookup->count() == 1U);
    const size_t announcedBefore = harness.network()->announcedIds().size();

    // the affiliation clock expires the registration (shorter than the 75 s announcement timer); the expiry runs
    //  off the RF thread, so the MFID of the last RF TSBK belongs to an unrelated transaction
    HostTestHooks::p25SetLastMFId(*harness.m_control, p25::defines::MFG_MOT);
    HostTestHooks::p25ClockSiteData(*harness.m_control, 6000U);

    CHECK(lookup->count() == 0U);
    CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, wuid));
    CHECK(harness.network()->announcedIds().size() == announcedBefore);
    const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
    const std::vector<uint8_t>* cmd = findTSBK(tsbks, p25::defines::TSBKO::OSP_U_REG_CMD);
    REQUIRE(cmd != nullptr);
    CHECK((*cmd)[1U] == p25::defines::MFG_STANDARD);
    CHECK(getUint24(cmd->data(), 4U) == wuid);
    CHECK(HostTestHooks::p25LastMFId(*harness.m_control) == p25::defines::MFG_MOT);

    // the released WUID is reassigned
    CHECK(registerUnit(harness, 0xBB800U, 0x003U, 1002U) == wuid);
}

TEST_CASE("P25 services addressed to a roaming WUID never reach the network", "[p25][host][roaming][target]")
{
    const TSBKSiteDataGuard siteDataGuard;
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    P25HostHarness harness(true, true, localPort, 1U, false, false, true);
    harness.network()->activateForTest();
    prepareRoaming(harness, true, {});

    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
    const uint32_t wuid = registerUnit(harness, 0xBB800U, 0x002U, 1002U);
    REQUIRE(wuid == 9000000U);
    const uint32_t tsduBefore = harness.network()->tsduWriteCount();
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    SECTION("Unit_To_Unit_Request_Denied_Without_Unit_Call_Control") {
        buildUUVchRequest(1001U, wuid, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);

        // no availability check is aired and the WUID never reaches the network
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_UU_ANS) == nullptr);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, p25::defines::TSBKO::OSP_DENY_RSP);
        REQUIRE(deny != nullptr);
        CHECK((*deny)[3U] == p25::defines::ReasonCode::DENY_SYS_UNSUPPORTED_SVC);
        CHECK(harness.network()->tsduWriteCount() == tsduBefore);

        // nor is a request from the roamer set up; it is denied here
        buildUUVchRequest(wuid, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> fromRoamer = drainTSBKs(*harness.m_control);
        deny = findTSBK(fromRoamer, p25::defines::TSBKO::OSP_DENY_RSP);
        REQUIRE(deny != nullptr);
        CHECK((*deny)[3U] == p25::defines::ReasonCode::DENY_SYS_UNSUPPORTED_SVC);
        CHECK(getUint24(deny->data(), 7U) == wuid);
        CHECK(harness.network()->tsduWriteCount() == tsduBefore);
    }
}

TEST_CASE("P25 voice and data network writes name a roamer by its home identity and suppress unheld roaming WUIDs", "[p25][host][roaming][guards]")
{
    const TSBKSiteDataGuard siteDataGuard;
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    P25HostHarness harness(true, true, localPort, 1U, false, false, true);
    harness.network()->activateForTest();
    prepareRoaming(harness, true, {});

    SECTION("Voice_And_Terminators_From_A_Roamer_Carry_Its_Home_Identity") {
        const uint32_t wuid = registerUnit(harness, 0xBB800U, 0x002U, 1001U);
        REQUIRE(wuid == 9000000U);

        p25::lc::LC lc;
        lc.setLCO(p25::defines::LCO::GROUP);
        lc.setGroup(true);
        lc.setSrcId(wuid);
        lc.setDstId(4001U);

        uint32_t before = harness.network()->voiceWriteCount();
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
        REQUIRE(harness.network()->voiceWriteCount() == before + 1U);
        CHECK(harness.network()->lastVoiceLC().getSrcId() == 1001U);
        CHECK(harness.network()->lastVoiceLC().getNetId() == 0xBB800U);
        CHECK(harness.network()->lastVoiceLC().getSysId() == 0x002U);
        CHECK(harness.network()->lastVoiceLC().getDstId() == 4001U);
        CHECK(harness.network()->lastVoiceControlByte() == network::NET_CTRL_SRC_SUID);

        // message header: Unit ID in 5-7, home System ID in 11-12, flag in 14, home WACN ID in 16-18
        const std::vector<uint8_t> header = harness.network()->ldu1Header(harness.network()->lastVoiceLC(),
            harness.network()->lastVoiceControlByte());
        CHECK(header[5U] == 0x00U);
        CHECK(header[6U] == 0x03U);
        CHECK(header[7U] == 0xE9U);
        CHECK(header[11U] == 0x00U);
        CHECK(header[12U] == 0x02U);
        CHECK(header[14U] == 0x04U);
        CHECK(header[16U] == 0x0BU);
        CHECK(header[17U] == 0xB8U);
        CHECK(header[18U] == 0x00U);

        // without the flag the header keeps naming this site, whatever the link control holds
        const std::vector<uint8_t> plain = harness.network()->ldu1Header(harness.network()->lastVoiceLC(), 0x00U);
        CHECK(plain[11U] == 0x00U);
        CHECK(plain[12U] == 0x01U);
        CHECK(plain[14U] == 0x00U);

        // a pool WUID no roamer holds never reaches the network
        lc.setSrcId(wuid + 1U);
        before = harness.network()->voiceWriteCount();
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
        CHECK(harness.network()->voiceWriteCount() == before);

        // the terminator that ends the transmission names the roamer the same way
        lc.setSrcId(wuid);
        uint32_t termBefore = harness.network()->tduWriteCount();
        HostTestHooks::p25WriteTerminator(*harness.m_control, lc);
        REQUIRE(harness.network()->tduWriteCount() == termBefore + 1U);
        CHECK(harness.network()->lastTDULC().getSrcId() == 1001U);
        CHECK(harness.network()->lastTDULC().getSysId() == 0x002U);
        CHECK(harness.network()->lastTDUControlByte() == network::NET_CTRL_SRC_SUID);

        // the terminator sent when the call termination timer runs out names the roamer the same way
        uint32_t tduBefore = harness.network()->tduWriteCount();
        HostTestHooks::p25ArmCallTermination(*harness.m_control, wuid, 4001U);
        HostTestHooks::p25RunOutCallTermination(*harness.m_control);
        REQUIRE(harness.network()->tduWriteCount() == tduBefore + 1U);
        CHECK(harness.network()->lastTDULC().getSrcId() == 1001U);
        CHECK(harness.network()->lastTDULC().getNetId() == 0xBB800U);
        CHECK(harness.network()->lastTDULC().getSysId() == 0x002U);
        CHECK(harness.network()->lastTDULC().getDstId() == 4001U);
        CHECK(harness.network()->lastTDUControlByte() == network::NET_CTRL_SRC_SUID);

        // and is not sent at all for a pool WUID no roamer holds
        tduBefore = harness.network()->tduWriteCount();
        HostTestHooks::p25ArmCallTermination(*harness.m_control, wuid + 1U, 4001U);
        HostTestHooks::p25RunOutCallTermination(*harness.m_control);
        CHECK(harness.network()->tduWriteCount() == tduBefore);

        // unit-to-unit voice from a roamer carries its home identity
        lc.setLCO(p25::defines::LCO::PRIVATE);
        lc.setGroup(false);
        lc.setSrcId(wuid);
        lc.setDstId(1002U);
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
        REQUIRE(harness.network()->voiceWriteCount() == before + 1U);
        CHECK(harness.network()->lastVoiceLC().getSrcId() == 1001U);
        CHECK(harness.network()->lastVoiceLC().getDstId() == 1002U);
        CHECK(harness.network()->lastVoiceLC().getNetId() == 0xBB800U);
        CHECK(harness.network()->lastVoiceLC().getSysId() == 0x002U);
        CHECK(harness.network()->lastVoiceControlByte() == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_U2U));

        // and to a pool WUID no roamer holds it is not written
        lc.setSrcId(1002U);
        lc.setDstId(wuid + 1U);
        before = harness.network()->voiceWriteCount();
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
        CHECK(harness.network()->voiceWriteCount() == before);
    }

    SECTION("Voice_Channel_Learns_The_Roaming_Source_With_The_Permit") {
        using network::roaming::SUID;
        const SUID roamer = { 0xBB800U, 0x002U, 1001U };

        // a second host with no WUID pool of its own, as a voice channel has
        P25HostHarness voice(false, false, 0U, 2U, false, false, true);
        SUID found;
        CHECK_FALSE(voice.m_control->isRoamingWuid(9000005U));
        CHECK_FALSE(voice.m_control->roamingSource(9000005U, found));

        voice.m_control->permittedTG(4001U);
        voice.m_control->permittedRoamingSource(9000005U, roamer, 9000000U, 9000010U);
        REQUIRE(voice.m_control->roamingSource(9000005U, found));
        CHECK(found == roamer);
        CHECK(voice.m_control->networkSourceToAir(roamer) == 9000005U);
        CHECK(voice.m_control->networkSourceToAir(SUID{ 0xBB800U, 0x002U, 1002U }) == 0U);

        // any other pool WUID is known to be a roamer's, but has no identity here
        CHECK(voice.m_control->isRoamingWuid(9000006U));
        CHECK_FALSE(voice.m_control->roamingSource(9000006U, found));
        CHECK_FALSE(voice.m_control->isRoamingWuid(9000011U));

        // the mapping lasts for one permit
        voice.m_control->permittedTG(4002U);
        CHECK_FALSE(voice.m_control->roamingSource(9000005U, found));
        CHECK(voice.m_control->isRoamingWuid(9000005U));
    }

    SECTION("Data") {
        p25::data::DataHeader header;

        // home logical link is written (proves the observation works)
        header.setLLId(1001U);
        uint32_t before = harness.network()->pduWriteCount();
        HostTestHooks::p25WriteDataNetwork(*harness.m_control, header, false);
        CHECK(harness.network()->pduWriteCount() == before + 1U);

        // roaming logical link (unextended source, or destination)
        header.setLLId(9000000U);
        before = harness.network()->pduWriteCount();
        HostTestHooks::p25WriteDataNetwork(*harness.m_control, header, false);
        CHECK(harness.network()->pduWriteCount() == before);

        // extended addressing: roaming source, home destination
        header.setLLId(1001U);
        header.setSrcLLId(9000000U);
        HostTestHooks::p25WriteDataNetwork(*harness.m_control, header, true);
        CHECK(harness.network()->pduWriteCount() == before);

        // extended addressing: home source, roaming destination
        header.setLLId(9000000U);
        header.setSrcLLId(1001U);
        HostTestHooks::p25WriteDataNetwork(*harness.m_control, header, true);
        CHECK(harness.network()->pduWriteCount() == before);
    }
}

/**
 * @brief Link control of an LDU1 aired by the host, as decoded from the on-air frame.
 */
struct AiredLDU1LC {
    uint8_t lco = 0U;                           //!< Link control opcode (octet 0, b5-b0).
    bool protect = false;                       //!< Protect flag (octet 0, b7).
    ulong64_t octets = 0U;                      //!< Link control octets 1-8, octet 1 in the most significant byte.
    uint32_t srcId = 0U;                        //!< Source address or Source ID as decoded for the LCO.
};

/**
 * @brief Drains queued RF frames and decodes the link control of every aired LDU1.
 * @param control P25 controller.
 * @returns std::vector<AiredLDU1LC> Link controls of the aired LDU1s, in queue order.
 */
static std::vector<AiredLDU1LC> drainAiredLDU1LCs(p25::Control& control)
{
    std::vector<AiredLDU1LC> lcs;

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

        p25::lc::LC lc;
        REQUIRE(lc.decodeLDU1(frame + 2U));
        AiredLDU1LC aired;
        aired.lco = lc.getLCO();
        aired.protect = lc.getProtect();
        aired.octets = lc.getRS();
        aired.srcId = lc.getSrcId();
        lcs.push_back(aired);
    }

    return lcs;
}

TEST_CASE("P25 explicit source ID link control on network voice from a roamer carries its complete home identity",
    "[p25][host][roaming][voice][explicit-source]")
{
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;

    // a voice channel of site $BB800.$001 with the roaming WUID pool, permitted for talkgroup 4001; its FNE answered
    //  as capable of home identities
    P25HostHarness harness(false, true, 0U, 1U, false, false, true);
    harness.network()->activateForTest();
    harness.network()->setMasterP25CapableForTest(true);
    HostTestHooks::p25SetSiteData(*harness.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
    REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, {}, 9000000U, 9000010U, false));
    HostTestHooks::p25SetAllowExplicitSourceId(*harness.m_control, true);
    harness.m_control->permittedTG(4001U);

    // plays three network superframes of a group call to talkgroup 4001 and returns the aired LDU1 link controls
    //  (with corruptLDU1Frames the host finds none of the LDU1 DFSI voice frames and airs the message header's
    //  addresses, the source as this site shows it)
    auto airCall = [&](uint32_t srcId, uint32_t netId, uint32_t sysId, uint8_t controlByte, bool corruptLDU1Frames = false) {
        p25::lc::LC lc;
        lc.setLCO(LCO::GROUP);
        lc.setMFId(MFG_STANDARD);
        lc.setGroup(true);
        lc.setSrcId(srcId);
        lc.setDstId(4001U);
        lc.setNetId(netId);
        lc.setSysId(sysId);
        for (uint32_t i = 0U; i < 3U; i++) {
            harness.network()->queueVoice(lc, DUID::LDU1, controlByte, corruptLDU1Frames);
            HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
            harness.network()->queueVoice(lc, DUID::LDU2, controlByte);
            HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        }
        REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
        return drainAiredLDU1LCs(*harness.m_control);
    };

    auto findLCO = [](const std::vector<AiredLDU1LC>& lcs, uint8_t lco) {
        const AiredLDU1LC* found = nullptr;
        for (const AiredLDU1LC& lc : lcs) {
            if (lc.lco == lco) {
                found = &lc;
                break;
            }
        }
        return found;
    };

    /*
    ** Source ID Extension (TIA-102.AABF-D 7.3.32, LCO 9, SF=1): octet 1 reserved, octets 2-4 (b3-b0) Network ID,
    ** octet 4 (b3-b0) and octet 5 System ID, octets 6-8 Source ID. For SUID $BB800.$002.1001 ($0003E9):
    ** 00 | BB 80 0 | 0 02 | 00 03 E9.
    */
    const ulong64_t roamerSuid = 0x00BB8000020003E9ULL;

    SECTION("Roamer_Registered_Here_Is_Named_By_Its_Home_Unit_ID_Not_Its_WUID") {
        const p25::lookups::P25WuidLookup::SUID suid = { 0xBB800U, 0x002U, 1001U };
        const uint32_t wuid = HostTestHooks::p25WuidLookup(*harness.m_control)->allocate(suid);
        REQUIRE(wuid == 9000000U);

        // the voice-user link control carries the WUID as the source address at this site, flagged S; the Source
        //  ID Extension must not pair it with the home WACN ID and System ID (00 BB 80 00 02 89 54 40)
        const std::vector<AiredLDU1LC> lcs = airCall(1001U, 0xBB800U, 0x002U, network::NET_CTRL_SRC_SUID, true);
        const AiredLDU1LC* user = findLCO(lcs, LCO::GROUP);
        REQUIRE(user != nullptr);
        CHECK(user->srcId == wuid);
        CHECK(((user->octets >> 40) & 0x01U) == 0x01U);                            // octet 3 (b0): S (AABF-D 7.3.1)

        const AiredLDU1LC* ext = findLCO(lcs, LCO::EXPLICIT_SOURCE_ID);
        REQUIRE(ext != nullptr);
        CHECK_FALSE(ext->protect);
        CHECK(ext->octets == roamerSuid);
    }

    SECTION("Roamer_Not_Registered_Here_Is_Named_By_Its_Home_Unit_ID") {
        // with no address at this site the voice-user link control shows source address 0
        const std::vector<AiredLDU1LC> lcs = airCall(1001U, 0xBB800U, 0x002U, network::NET_CTRL_SRC_SUID, true);
        const AiredLDU1LC* user = findLCO(lcs, LCO::GROUP);
        REQUIRE(user != nullptr);
        CHECK(user->srcId == 0U);

        const AiredLDU1LC* ext = findLCO(lcs, LCO::EXPLICIT_SOURCE_ID);
        REQUIRE(ext != nullptr);
        CHECK(ext->octets == roamerSuid);
    }

    SECTION("Roamer_With_Intact_Voice_Frames_Is_Named_By_Its_Home_Unit_ID") {
        // the call as the FNE relays it: the link control the Source ID Extension replaces names the roamer by its
        //  WUID, which the extension must not pair with the home WACN ID and System ID
        const p25::lookups::P25WuidLookup::SUID suid = { 0xBB800U, 0x002U, 1001U };
        REQUIRE(HostTestHooks::p25WuidLookup(*harness.m_control)->allocate(suid) == 9000000U);
        const std::vector<AiredLDU1LC> lcs = airCall(1001U, 0xBB800U, 0x002U, network::NET_CTRL_SRC_SUID);
        const AiredLDU1LC* ext = findLCO(lcs, LCO::EXPLICIT_SOURCE_ID);
        REQUIRE(ext != nullptr);
        CHECK(ext->octets == roamerSuid);
    }

    SECTION("Ordinary_Source_Of_Another_System_Keeps_The_Source_Address_It_Was_Sent_With") {
        // a source not flagged as named by its home identity, in traffic whose header names System $003 (a sender
        //  of that system), is carried as sent: 00 | BB 80 0 | 0 03 | 00 07 D1 for $BB800.$003 and 2001 ($0007D1)
        p25::lc::LC::setSiteData(p25::SiteData(0xBB800U, 0x003U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
        p25::lc::LC lc;
        lc.setLCO(LCO::GROUP);
        lc.setMFId(MFG_STANDARD);
        lc.setGroup(true);
        lc.setSrcId(2001U);
        lc.setDstId(4001U);
        harness.network()->queueVoice(lc, DUID::LDU1, 0U);
        harness.network()->queueVoice(lc, DUID::LDU2, 0U);
        harness.network()->queueVoice(lc, DUID::LDU1, 0U);
        harness.network()->queueVoice(lc, DUID::LDU2, 0U);
        harness.network()->queueVoice(lc, DUID::LDU1, 0U);
        harness.network()->queueVoice(lc, DUID::LDU2, 0U);
        p25::lc::LC::setSiteData(p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
        for (uint32_t i = 0U; i < 6U; i++) {
            HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        }
        REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);

        const std::vector<AiredLDU1LC> lcs = drainAiredLDU1LCs(*harness.m_control);
        const AiredLDU1LC* ext = findLCO(lcs, LCO::EXPLICIT_SOURCE_ID);
        REQUIRE(ext != nullptr);
        CHECK(ext->octets == 0x00BB8000030007D1ULL);
    }

    SECTION("Source_Of_This_System_Draws_No_Explicit_Source_ID") {
        const std::vector<AiredLDU1LC> lcs = airCall(2001U, 0U, 0U, 0U);
        CHECK(findLCO(lcs, LCO::EXPLICIT_SOURCE_ID) == nullptr);
        const AiredLDU1LC* user = findLCO(lcs, LCO::GROUP);
        REQUIRE(user != nullptr);
        CHECK(user->srcId == 2001U);
        CHECK(((user->octets >> 40) & 0x01U) == 0x00U);                            // octet 3 (b0): S clear
    }
}

TEST_CASE("P25 network voice from a roamer names the source alike in every LDU1 of the call",
    "[p25][host][roaming][voice][explicit-source]")
{
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;

    // a voice channel of site $BB800.$001 with the roaming WUID pool, permitted for talkgroup 4001; its FNE answered
    //  as capable of home identities
    P25HostHarness harness(false, true, 0U, 1U, false, false, true);
    harness.network()->activateForTest();
    harness.network()->setMasterP25CapableForTest(true);
    HostTestHooks::p25SetSiteData(*harness.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
    REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, {}, 9000000U, 9000010U, false));
    HostTestHooks::p25SetAllowExplicitSourceId(*harness.m_control, true);
    harness.m_control->permittedTG(4001U);

    // plays four network superframes of a group call to talkgroup 4001 whose header and intact LDU1 voice frames both
    //  carry srcId as the source, and returns the link controls of the four aired LDU1s
    auto airCall = [&](uint32_t srcId, uint32_t netId, uint32_t sysId, uint8_t controlByte) {
        p25::lc::LC lc;
        lc.setLCO(LCO::GROUP);
        lc.setMFId(MFG_STANDARD);
        lc.setGroup(true);
        lc.setSrcId(srcId);
        lc.setDstId(4001U);
        lc.setNetId(netId);
        lc.setSysId(sysId);
        for (uint32_t i = 0U; i < 4U; i++) {
            harness.network()->queueVoice(lc, DUID::LDU1, controlByte);
            HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
            harness.network()->queueVoice(lc, DUID::LDU2, controlByte);
            HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        }
        REQUIRE(HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO);
        return drainAiredLDU1LCs(*harness.m_control);
    };

    // octet 3 (b0) of the Group Voice Channel User LC: S, Explicit Source ID Required (TIA-102.AABF-D 7.3.1)
    auto sBit = [](const AiredLDU1LC& lc) { return (uint32_t)((lc.octets >> 40) & 0x01U); };

    // Source ID Extension (AABF-D 7.3.32) for SUID $BB800.$002.1001 ($0003E9): 00 | BB 80 0 | 0 02 | 00 03 E9
    const ulong64_t roamerSuid = 0x00BB8000020003E9ULL;

    /*
    ** With explicit source signaling every voice-user LC of a talker of another Home system is flagged S and is
    ** followed by the Source ID Extension: S clear would assert that the talker's SUID is the site's WACN ID and
    ** System ID with the Source Address (AABF-D 7.3.1), so a signaling slot nothing displaced airs the voice-user LC
    ** flagged S and the extension follows it. The Source Address of every voice-user LC is the address this site
    ** shows for the source: its WUID, or 0 when it has none (AABF-D 7.3.1: an unassigned Source Address is 0); the
    ** home Unit ID appears only in the extension.
    */
    auto checkRoamerCall = [&](const std::vector<AiredLDU1LC>& lcs, uint32_t address) {
        REQUIRE(lcs.size() == 4U);
        for (uint32_t i : { 0U, 2U }) {
            INFO("LDU1 " << (i + 1U));
            CHECK(lcs[i].lco == LCO::GROUP);
            CHECK(lcs[i].srcId == address);
            CHECK(sBit(lcs[i]) == 1U);
        }

        for (uint32_t i : { 1U, 3U }) {
            INFO("LDU1 " << (i + 1U));
            CHECK(lcs[i].lco == LCO::EXPLICIT_SOURCE_ID);
            CHECK(lcs[i].octets == roamerSuid);
        }
    };

    SECTION("Roamer_Registered_Here_Is_Its_WUID_In_Every_LDU1") {
        const p25::lookups::P25WuidLookup::SUID suid = { 0xBB800U, 0x002U, 1001U };
        REQUIRE(HostTestHooks::p25WuidLookup(*harness.m_control)->allocate(suid) == 9000000U);
        checkRoamerCall(airCall(1001U, 0xBB800U, 0x002U, network::NET_CTRL_SRC_SUID), 9000000U);
    }

    SECTION("Roamer_Not_Registered_Here_Is_Source_Address_0_In_Every_LDU1") {
        checkRoamerCall(airCall(1001U, 0xBB800U, 0x002U, network::NET_CTRL_SRC_SUID), 0U);
    }

    SECTION("Source_Of_This_System_Keeps_Its_Unit_ID_Unflagged_In_Every_LDU1") {
        const std::vector<AiredLDU1LC> lcs = airCall(2001U, 0U, 0U, 0U);
        REQUIRE(lcs.size() == 4U);
        for (uint32_t i = 0U; i < 4U; i++) {
            INFO("LDU1 " << (i + 1U));
            CHECK(lcs[i].lco == LCO::GROUP);
            CHECK(lcs[i].srcId == 2001U);
            CHECK(sBit(lcs[i]) == 0U);
        }
    }
}

TEST_CASE("P25 RF TDULC from a roamer reaches the network named by its home identity", "[p25][host][roaming][tdulc]")
{
    const TSBKSiteDataGuard siteDataGuard;
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    P25HostHarness harness(true, true, localPort, 1U, false, false, true);
    harness.network()->activateForTest();
    prepareRoaming(harness, true, {});

    const uint32_t wuid = registerUnit(harness, 0xBB800U, 0x002U, 1001U);
    REQUIRE(wuid == 9000000U);

    SECTION("Group_Terminator_Names_The_Roamer") {
        p25::lc::tdulc::LC_GROUP tdulc;
        tdulc.setSrcId(wuid);
        tdulc.setDstId(4001U);

        const uint32_t before = harness.network()->tdulcWriteCount();
        HostTestHooks::p25WriteRFTDULC(*harness.m_control, &tdulc);
        REQUIRE(harness.network()->tdulcWriteCount() == before + 1U);
        const p25::lc::LC& lc = harness.network()->lastTDULCWriteLC();
        CHECK(lc.getSrcId() == 1001U);
        CHECK(lc.getDstId() == 4001U);
        CHECK(lc.getNetId() == 0xBB800U);
        CHECK(lc.getSysId() == 0x002U);
        CHECK(harness.network()->lastTDULCControlByte() == network::NET_CTRL_SRC_SUID);

        // message header: Unit ID in 5-7, home System ID in 11-12, flag in 14, home WACN ID in 16-18, DUID in 22
        const std::vector<uint8_t> header = harness.network()->tdulcHeader(lc, harness.network()->lastTDULCControlByte());
        const uint8_t expected[24U] = {
            'P', '2', '5', 'D', (uint8_t)p25::defines::LCO::GROUP, 0x00U, 0x03U, 0xE9U, 0x00U, 0x0FU, 0xA1U, 0x00U,
            0x02U, 0x00U, 0x04U, 0x00U, 0x0BU, 0xB8U, 0x00U, 0x00U, 0x00U, 0x00U, (uint8_t)p25::defines::DUID::TDULC,
            (uint8_t)p25::defines::P25_TDULC_FRAME_LENGTH_BYTES };
        for (uint32_t i = 0U; i < 24U; i++) {
            INFO("byte " << i);
            CHECK(header[i] == expected[i]);
        }
    }

    SECTION("Private_Terminator_Names_The_Roamer") {
        p25::lc::tdulc::LC_PRIVATE tdulc;
        tdulc.setSrcId(wuid);
        tdulc.setDstId(1002U);

        const uint32_t before = harness.network()->tdulcWriteCount();
        HostTestHooks::p25WriteRFTDULC(*harness.m_control, &tdulc);
        REQUIRE(harness.network()->tdulcWriteCount() == before + 1U);
        CHECK(harness.network()->lastTDULCWriteLC().getSrcId() == 1001U);
        CHECK(harness.network()->lastTDULCWriteLC().getDstId() == 1002U);
        CHECK(harness.network()->lastTDULCWriteLC().getSysId() == 0x002U);
        CHECK(harness.network()->lastTDULCControlByte() == network::NET_CTRL_SRC_SUID);
    }

    SECTION("Unnamed_Pool_WUID_Never_Leaves_The_Site") {
        p25::lc::tdulc::LC_GROUP tdulc;
        tdulc.setSrcId(wuid + 1U);
        tdulc.setDstId(4001U);

        const uint32_t before = harness.network()->tdulcWriteCount();
        HostTestHooks::p25WriteRFTDULC(*harness.m_control, &tdulc);
        CHECK(harness.network()->tdulcWriteCount() == before);
    }

    SECTION("Own_Unit_And_Call_Termination_Stay_As_Received") {
        p25::lc::tdulc::LC_GROUP group;
        group.setSrcId(1002U);
        group.setDstId(4001U);
        HostTestHooks::p25WriteRFTDULC(*harness.m_control, &group);
        CHECK(harness.network()->lastTDULCWriteLC().getSrcId() == 1002U);
        CHECK(harness.network()->lastTDULCControlByte() == 0x00U);

        // a call termination names no source and carries the site's own system in the header
        p25::lc::tdulc::LC_CALL_TERM term;
        term.setDstId(4001U);
        const uint32_t before = harness.network()->tdulcWriteCount();
        HostTestHooks::p25WriteRFTDULC(*harness.m_control, &term);
        REQUIRE(harness.network()->tdulcWriteCount() == before + 1U);
        CHECK(harness.network()->lastTDULCWriteLC().getSrcId() == 0U);
        CHECK(harness.network()->lastTDULCControlByte() == 0x00U);
        const std::vector<uint8_t> header = harness.network()->tdulcHeader(harness.network()->lastTDULCWriteLC(), 0x00U);
        CHECK(header[11U] == 0x00U);
        CHECK(header[12U] == 0x01U);
        CHECK(header[14U] == 0x00U);
    }
}

TEST_CASE("P25 call termination timer names a roamer as known when the call ended", "[p25][host][roaming][call-termination]")
{
    using network::roaming::SUID;
    const SUID roamer = { 0xBB800U, 0x002U, 1001U };

    // a voice channel knows the roamer only through its permit
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    P25HostHarness voice(false, true, localPort, 2U, false, false, true);
    voice.network()->activateForTest();
    voice.m_control->permittedTG(4001U);
    voice.m_control->permittedRoamingSource(9000005U, roamer, 9000000U, 9000010U);

    SECTION("Unpermit_Before_The_Timer_Runs_Out") {
        HostTestHooks::p25ArmCallTermination(*voice.m_control, 9000005U, 4001U);

        // the control channel releases the grant and withdraws the permit before the timer runs out
        voice.m_control->permittedTG(0U);
        SUID found;
        REQUIRE_FALSE(voice.m_control->roamingSource(9000005U, found));

        const uint32_t before = voice.network()->tduWriteCount();
        HostTestHooks::p25RunOutCallTermination(*voice.m_control);
        REQUIRE(voice.network()->tduWriteCount() == before + 1U);
        CHECK(voice.network()->lastTDULC().getSrcId() == 1001U);
        CHECK(voice.network()->lastTDULC().getNetId() == 0xBB800U);
        CHECK(voice.network()->lastTDULC().getSysId() == 0x002U);
        CHECK(voice.network()->lastTDULC().getDstId() == 4001U);
        CHECK(voice.network()->lastTDUControlByte() == network::NET_CTRL_SRC_SUID);
    }

    SECTION("Unnamed_Pool_WUID_Stays_Unsent_After_A_New_Permit") {
        HostTestHooks::p25ArmCallTermination(*voice.m_control, 9000006U, 4001U);
        voice.m_control->permittedTG(0U);

        const uint32_t before = voice.network()->tduWriteCount();
        HostTestHooks::p25RunOutCallTermination(*voice.m_control);
        CHECK(voice.network()->tduWriteCount() == before);
    }
}

TEST_CASE("P25 grant release names a roaming source by the identity the network granted it under", "[p25][host][roaming][grant]")
{
    const TSBKSiteDataGuard siteDataGuard;
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);

    // a control channel that leaves grant decisions to the network
    P25HostHarness harness(false, true, localPort, 1U, false, false, true);
    harness.network()->activateForTest();
    prepareRoaming(harness, true, {});

    p25::lookups::P25WuidLookup::SUID suid;
    suid.netId = 0xBB800U;
    suid.sysId = 0x002U;
    suid.unitId = 1001U;
    const uint32_t wuid = HostTestHooks::p25WuidLookup(*harness.m_control)->allocate(suid);
    REQUIRE(wuid != 0U);

    SECTION("Roaming_Source") {
        HostTestHooks::p25WriteNetworkGrantRelease(*harness.m_control, wuid, 4001U, false);

        REQUIRE(harness.network()->grantReleases().size() == 1U);
        const P25TestNetwork::GrantReleaseWrite& rel = harness.network()->grantReleases()[0U];
        CHECK(rel.srcId == 1001U);
        CHECK(rel.dstId == 4001U);
        CHECK_FALSE(rel.unitToUnit);
        CHECK(rel.netId == 0xBB800U);
        CHECK(rel.sysId == 0x002U);
    }

    SECTION("Own_Unit") {
        HostTestHooks::p25WriteNetworkGrantRelease(*harness.m_control, 1002U, 4001U, false);

        REQUIRE(harness.network()->grantReleases().size() == 1U);
        CHECK(harness.network()->grantReleases()[0U].srcId == 1002U);
        CHECK(harness.network()->grantReleases()[0U].netId == 0U);
        CHECK(harness.network()->grantReleases()[0U].sysId == 0U);
    }

    SECTION("Unnamed_Pool_WUID") {
        HostTestHooks::p25WriteNetworkGrantRelease(*harness.m_control, wuid + 1U, 4001U, false);
        CHECK(harness.network()->grantReleases().empty());
    }
}

/**
 * @brief Extended format Group Affiliation Response decoded from a drained AMBT PDU.
 */
struct ExtGroupAffRsp {
    uint32_t srcId = 0U;                        //!< Target unit address (the PDU LLID).
    uint32_t netId = 0U;                        //!< Group home WACN ID.
    uint32_t sysId = 0U;                        //!< Group home System ID.
    uint32_t groupId = 0U;                      //!< Group ID within its home system.
    uint32_t dstId = 0U;                        //!< Group address assigned at this site (0 when not accepted).
    uint32_t anncId = 0U;                       //!< Announcement Group Address.
    uint8_t response = 0xFFU;                   //!< Affiliation response (ResponseCode).
    uint8_t mfId = 0xFFU;                       //!< Manufacturer ID of the PDU header.
    std::vector<uint8_t> block;                 //!< Decoded first data block (octets 0-11).
};

/**
 * @brief Drains queued RF frames, keeping every TSDU's decoded TSBK and every extended Group Affiliation Response PDU.
 * @param control P25 controller.
 * @param[out] tsbks Raw TSBK bytes of the drained TSDUs, in queue order.
 * @param[out] rsps Extended Group Affiliation Responses, in queue order.
 */
static void drainFrames(p25::Control& control, std::vector<std::vector<uint8_t>>& tsbks, std::vector<ExtGroupAffRsp>& rsps)
{
    using namespace p25::defines;

    tsbks.clear();
    rsps.clear();

    uint8_t frame[P25_PDU_FRAME_LENGTH_BYTES + 2U];
    uint32_t len = 0U;
    while ((len = control.getFrame(frame)) > 0U) {
        if (frame[0U] == modem::TAG_EOT) {
            continue;
        }

        // decoded without the TSBK factory, which does not know every outbound opcode
        if (len == P25_TSDU_FRAME_LENGTH_BYTES + 2U) {
            uint8_t fec[P25_TSBK_FEC_LENGTH_BYTES] = { 0U };
            p25::P25Utils::decode(frame + 2U, fec, 114U, 318U);
            uint8_t raw[P25_TSBK_LENGTH_BYTES] = { 0U };
            edac::Trellis trellis;
            if (trellis.decode12(fec, raw)) {
                tsbks.push_back(std::vector<uint8_t>(raw, raw + P25_TSBK_LENGTH_BYTES));
            }
            continue;
        }

        // status symbols out, then the header block and the first data block after the preamble
        uint8_t pdu[P25_PDU_FRAME_LENGTH_BYTES];
        ::memset(pdu, 0x00U, sizeof(pdu));
        const uint32_t bits = p25::P25Utils::decode(frame + 2U, pdu, 0U, (len - 2U) * 8U);
        if (bits < P25_PREAMBLE_LENGTH_BITS + (2U * P25_PDU_FEC_LENGTH_BITS)) {
            continue;
        }

        uint8_t fec[P25_PDU_FEC_LENGTH_BYTES];
        ::memset(fec, 0x00U, sizeof(fec));
        Utils::getBitRange(pdu, fec, P25_PREAMBLE_LENGTH_BITS, P25_PDU_FEC_LENGTH_BITS);
        p25::data::DataHeader header;
        if (!header.decode(fec) || header.getFormat() != PDUFormatType::AMBT || header.getAMBTOpcode() != TSBKO::IOSP_GRP_AFF) {
            continue;
        }

        ::memset(fec, 0x00U, sizeof(fec));
        Utils::getBitRange(pdu, fec, P25_PREAMBLE_LENGTH_BITS + P25_PDU_FEC_LENGTH_BITS, P25_PDU_FEC_LENGTH_BITS);
        uint8_t block[P25_PDU_UNCONFIRMED_LENGTH_BYTES];
        edac::Trellis trellis;
        REQUIRE(trellis.decode12(fec, block));

        ExtGroupAffRsp rsp;
        rsp.srcId = header.getLLId();
        rsp.netId = ((uint32_t)header.getAMBTField8() << 12) | ((uint32_t)header.getAMBTField9() << 4) | (block[0U] >> 4);
        rsp.sysId = ((uint32_t)(block[0U] & 0x0FU) << 8) | block[1U];
        rsp.groupId = GET_UINT16(block, 2U);
        rsp.anncId = GET_UINT16(block, 4U);
        rsp.dstId = GET_UINT16(block, 6U);
        rsp.response = block[8U] & 0x03U;
        rsp.mfId = header.getMFId();
        rsp.block.assign(block, block + P25_PDU_UNCONFIRMED_LENGTH_BYTES);
        rsps.push_back(rsp);
    }

    // a PDU written within the native-modem guard of the last one would wait for the guard
    HostTestHooks::p25SetRFPDUPacing(control, 0U);
}

/**
 * @brief Builds a decoded extended Group Affiliation Request.
 * @param srcId Requesting unit address.
 * @param netId Group home WACN ID.
 * @param sysId Group home System ID.
 * @param groupId Group ID.
 * @returns std::unique_ptr<p25::lc::AMBT> Decoded request.
 */
static std::unique_ptr<p25::lc::AMBT> buildExtendedGroupAffRequest(uint32_t srcId, uint32_t netId, uint32_t sysId, uint16_t groupId)
{
    p25::data::DataHeader header;
    header.setFormat(p25::defines::PDUFormatType::AMBT);
    header.setSAP(p25::defines::PDUSAP::TRUNK_CTRL);
    header.setMFId(p25::defines::MFG_STANDARD);
    header.setOutbound(false);
    header.setLLId(srcId);
    header.setBlocksToFollow(1U);
    header.setAMBTOpcode(p25::defines::TSBKO::IOSP_GRP_AFF);
    header.setAMBTField8((netId >> 12) & 0xFFU);
    header.setAMBTField9((netId >> 4) & 0xFFU);

    uint8_t raw[p25::defines::P25_PDU_UNCONFIRMED_LENGTH_BYTES] = { 0U };
    raw[0U] = (uint8_t)(((netId & 0x0FU) << 4) | ((sysId >> 8) & 0x0FU));
    raw[1U] = (uint8_t)(sysId & 0xFFU);
    raw[2U] = (uint8_t)(groupId >> 8);
    raw[3U] = (uint8_t)(groupId & 0xFFU);

    p25::data::DataBlock blocks[1U];
    blocks[0U].setFormat(header);
    blocks[0U].setData(raw);

    std::unique_ptr<p25::lc::AMBT> ambt = p25::lc::tsbk::TSBKFactory::createAMBT(header, blocks);
    REQUIRE(ambt != nullptr);
    return ambt;
}

TEST_CASE("P25 roaming group map parsing is strict", "[p25][host][roaming][config][group]")
{
    auto parse = [](const std::string& document, std::unordered_map<uint64_t, uint32_t>& groupMap) {
        yaml::Node root;
        REQUIRE(yaml::Parse(root, document));
        return HostTestHooks::p25ParseRoamingGroupMap(root["roamingGroupMap"], groupMap);
    };

    std::unordered_map<uint64_t, uint32_t> groupMap;

    // absent, empty and `[]` are an empty map
    CHECK(parse("allowRoaming: true\n", groupMap));
    CHECK(groupMap.empty());
    CHECK(parse("roamingGroupMap: []\n", groupMap));
    CHECK(groupMap.empty());
    CHECK(parse("roamingGroupMap:\nallowRoaming: true\n", groupMap));
    CHECK(groupMap.empty());

    REQUIRE(parse("roamingGroupMap:\n  - DEE01.001.01F4=500\n  - bb800.2a5.FFFF=65534\n", groupMap));
    REQUIRE(groupMap.size() == 2U);
    // key: WACN ID << 28 | System ID << 16 | Group ID
    CHECK(groupMap.at(0xDEE01001'01F4ULL) == 500U);
    CHECK(groupMap.at(0xBB8002A5'FFFFULL) == 65534U);

    // anything else is rejected whole
    const char* bad[] = {
        "roamingGroupMap: DEE01.001.01F4=500\n",
        "roamingGroupMap:\n  - DEE01.001.01F4\n",
        "roamingGroupMap:\n  - DEE01.001.01F4=\n",
        "roamingGroupMap:\n  - DEE01.001.01F4=0\n",
        "roamingGroupMap:\n  - DEE01.001.01F4=65535\n",
        "roamingGroupMap:\n  - DEE01.001.0000=500\n",
        "roamingGroupMap:\n  - DEE01.000.01F4=500\n",
        "roamingGroupMap:\n  - 100000.001.01F4=500\n",
        "roamingGroupMap:\n  - DEE01.1000.01F4=500\n",
        "roamingGroupMap:\n  - DEE01.001.10000=500\n",
        "roamingGroupMap:\n  - DEE01.001.01F4=5x\n",
        "roamingGroupMap:\n  - DEE01.001.01F4=-5\n",
        "roamingGroupMap:\n  - DEE01-001-01F4=500\n",
        "roamingGroupMap:\n  - DEE01.001.01F4=500\n  - DEE01.001.01F4=501\n"
    };
    for (const char* document : bad) {
        INFO(document);
        groupMap[1U] = 1U;
        CHECK_FALSE(parse(document, groupMap));
        CHECK(groupMap.empty());
    }
}

TEST_CASE("P25 extended group affiliation maps a group homed in another system to a local talkgroup", "[p25][host][roaming][group]")
{
    const TSBKSiteDataGuard siteDataGuard;
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    P25HostHarness harness(true, true, localPort, 1U, false, false, true);
    harness.network()->activateForTest();
    prepareRoaming(harness, true, {});

    yaml::Node root;
    REQUIRE(yaml::Parse(root, std::string("roamingGroupMap:\n  - BB800.002.01F4=600\n")));

    const uint32_t wuid = registerUnit(harness, 0xBB800U, 0x002U, 1001U);
    REQUIRE(wuid == 9000000U);

    SECTION("Mapped_Group_Is_Denied_Without_A_Roaming_Capable_FNE_Link") {
        // the group is served on its mapped talkgroup only once registered with its group home, which this link cannot do
        REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], true));
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(wuid, 0xBB800U, 0x002U, 500U)));
        CHECK_FALSE(HostTestHooks::p25IsGroupAff(*harness.m_control, wuid, 600U));
        CHECK_FALSE(HostTestHooks::p25IsGroupAff(*harness.m_control, wuid, 500U));
        CHECK(harness.network()->roamingWrites().empty());

        // the extended response is not a single block TSBK
        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<ExtGroupAffRsp> rsps;
        drainFrames(*harness.m_control, tsbks, rsps);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_GRP_AFF) == nullptr);
        REQUIRE(rsps.size() == 1U);
        CHECK(rsps[0U].response == p25::defines::ResponseCode::DENY);
        CHECK(rsps[0U].netId == 0xBB800U);
        CHECK(rsps[0U].sysId == 0x002U);
        CHECK(rsps[0U].groupId == 500U);
        CHECK(rsps[0U].dstId == 0U);
    }

    SECTION("Home_Group_In_An_Extended_Request_Keeps_Its_Group_ID") {
        REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], true));
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(wuid, 0xBB800U, 0x001U, 500U)));
        CHECK(HostTestHooks::p25IsGroupAff(*harness.m_control, wuid, 500U));
        CHECK(findTSBK(drainTSBKs(*harness.m_control), p25::defines::TSBKO::IOSP_GRP_AFF) != nullptr);
    }

    SECTION("Unmapped_Group_Is_Refused_When_Strict") {
        REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], true));
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(wuid, 0xBB800U, 0x002U, 501U)));
        CHECK_FALSE(HostTestHooks::p25IsGroupAff(*harness.m_control, wuid, 501U));
        CHECK(harness.network()->roamingWrites().empty());

        // refused outright in the extended response, rather than failed pending a registration with its group home
        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<ExtGroupAffRsp> rsps;
        drainFrames(*harness.m_control, tsbks, rsps);
        REQUIRE(rsps.size() == 1U);
        CHECK(rsps[0U].response == p25::defines::ResponseCode::REFUSED);
        CHECK(rsps[0U].netId == 0xBB800U);
        CHECK(rsps[0U].sysId == 0x002U);
        CHECK(rsps[0U].groupId == 501U);
        CHECK(rsps[0U].dstId == 0U);
    }

    SECTION("Unmapped_Group_Needs_Registration_On_The_Same_Numbered_Talkgroup_By_Default") {
        REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], false));
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(wuid, 0xBB800U, 0x002U, 501U)));
        CHECK_FALSE(HostTestHooks::p25IsGroupAff(*harness.m_control, wuid, 501U));

        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<ExtGroupAffRsp> rsps;
        drainFrames(*harness.m_control, tsbks, rsps);
        REQUIRE(rsps.size() == 1U);
        CHECK(rsps[0U].response == p25::defines::ResponseCode::DENY);
        CHECK(rsps[0U].groupId == 501U);
    }
}

TEST_CASE("P25 roaming System ID list parsing is strict", "[p25][host][roaming][config]")
{
    auto parse = [](const std::string& document, std::vector<uint32_t>& sysIds) {
        yaml::Node root;
        REQUIRE(yaml::Parse(root, document));
        return HostTestHooks::p25ParseRoamingSysIds(root["roamingSysIds"], sysIds);
    };

    std::vector<uint32_t> sysIds;

    CHECK(parse("allowRoaming: true\n", sysIds));
    CHECK(sysIds.empty());

    // the parser has no flow sequences: `[]` (the shipped default) and an empty value arrive as scalars
    sysIds = { 0x002U };
    CHECK(parse("roamingSysIds: []\n", sysIds));
    CHECK(sysIds.empty());
    CHECK(parse("roamingSysIds: [ ]\n", sysIds));
    CHECK(sysIds.empty());
    CHECK(parse("roamingSysIds:\nallowRoaming: true\n", sysIds));
    CHECK(sysIds.empty());

    // the shipped example layout
    {
        yaml::Node root;
        REQUIRE(yaml::Parse(root, std::string("protocols:\n    p25:\n        allowRoaming: false\n        roamingSysIds: []\n        roamingWuidStart: 0\n")));
        CHECK(HostTestHooks::p25ParseRoamingSysIds(root["protocols"]["p25"]["roamingSysIds"], sysIds));
        CHECK(sysIds.empty());
    }

    CHECK(parse("roamingSysIds:\n  - 2A5\n  - \"0x3B\"\n  - 100\n", sysIds));
    CHECK(sysIds == std::vector<uint32_t>({ 0x2A5U, 0x03BU, 0x100U }));

    // a scalar must not read as an empty (permit-all) list
    CHECK_FALSE(parse("roamingSysIds: 2A5\n", sysIds));
    CHECK_FALSE(parse("roamingSysIds: \"2A5\"\n", sysIds));
    CHECK_FALSE(parse("roamingSysIds: [2A5]\n", sysIds));

    // every entry must be a clean 12-bit hexadecimal value
    CHECK_FALSE(parse("roamingSysIds:\n  - 2G5\n", sysIds));
    CHECK_FALSE(parse("roamingSysIds:\n  - \"2A5h\"\n", sysIds));
    CHECK_FALSE(parse("roamingSysIds:\n  - \"-1\"\n", sysIds));
    CHECK_FALSE(parse("roamingSysIds:\n  - \" 2A5\"\n", sysIds));
    CHECK_FALSE(parse("roamingSysIds:\n  - 1000\n", sysIds));
    CHECK_FALSE(parse("roamingSysIds:\n  - 100000001\n", sysIds));

    // `WACN.SYSID` names a system of another WACN: the WACN ID in bits 31 - 12, the System ID in bits 11 - 0
    CHECK(parse("roamingSysIds:\n  - 12345.2A5\n  - 3B\n", sysIds));
    CHECK(sysIds == std::vector<uint32_t>({ 0x123452A5U, 0x03BU }));
    CHECK_FALSE(parse("roamingSysIds:\n  - 0.2A5\n", sysIds));
    CHECK_FALSE(parse("roamingSysIds:\n  - 123456.2A5\n", sysIds));
    CHECK_FALSE(parse("roamingSysIds:\n  - 12345.\n", sysIds));
    CHECK_FALSE(parse("roamingSysIds:\n  - \"12345. 2A5\"\n", sysIds));
    CHECK_FALSE(parse("roamingSysIds:\n  - 12345.1000\n", sysIds));
    CHECK_FALSE(parse("roamingSysIds:\n  - 12345.2A5.1\n", sysIds));
    CHECK_FALSE(parse("roamingSysIds:\n  - .2A5\n", sysIds));
}

TEST_CASE("P25 roaming never admits or lists a WACN in BEE00 - BEEFF", "[p25][host][roaming][wacn][protected]")
{
    const TSBKSiteDataGuard siteDataGuard;
    // duplex is required so single-block TSDUs are queued for getFrame() rather than written directly to the modem
    P25HostHarness harness(true, false, 0U, 1U, false, false, true);
    HostTestHooks::p25SetSiteData(*harness.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    SECTION("Configuration_Listing_A_Protected_System_Disables_Roaming") {
        // the parser checks the form only; the configuration refuses the range and leaves roaming off
        std::vector<uint32_t> sysIds;
        yaml::Node root;
        REQUIRE(yaml::Parse(root, std::string("roamingSysIds:\n  - BEE00.1B3\n")));
        REQUIRE(HostTestHooks::p25ParseRoamingSysIds(root["roamingSysIds"], sysIds));
        CHECK_FALSE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, sysIds, 9000000U, 9000010U));
        CHECK_FALSE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, { 0xBEE80001U }, 9000000U, 9000010U));
        CHECK_FALSE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, { 0xBEEFF001U, 0x002U }, 9000000U, 9000010U));
        // this site's own system, named with or without its WACN ID, is refused as before
        CHECK_FALSE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, { 0xBB800001U }, 9000000U, 9000010U));
        CHECK_FALSE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, { 0x001U }, 9000000U, 9000010U));
        // a neighbouring WACN outside the range is accepted
        CHECK(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, { 0xBED00001U, 0xBEF00001U }, 9000000U, 9000010U));
    }

    SECTION("Group_Map_Naming_A_Protected_WACN_Is_Invalid") {
        yaml::Node root;
        REQUIRE(yaml::Parse(root, std::string("roamingGroupMap:\n  - BEE00.002.01F4=600\n")));
        CHECK_FALSE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], true));
        REQUIRE(yaml::Parse(root, std::string("roamingGroupMap:\n  - 12345.002.01F4=600\n  - BEEFF.002.01F4=601\n")));
        CHECK_FALSE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], true));
        REQUIRE(yaml::Parse(root, std::string("roamingGroupMap:\n  - BEDFF.002.01F4=600\n  - BEF00.002.01F4=601\n")));
        CHECK(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], true));
    }

    // every WACN of the range is refused at once with the extended REG_DENY naming no WUID, even with
    //  roamingAllowUnverified on and an empty roamingSysIds (which permits every other system)
    for (uint32_t netId : { 0xBEE00U, 0xBEE01U, 0xBEE7FU, 0xBEEFEU, 0xBEEFFU }) {
        DYNAMIC_SECTION("Protected_WACN_Unit_Refused_" << std::hex << netId) {
            REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, {}, 9000000U, 9000010U));
            HostTestHooks::p25SetRoamingAllowUnverified(*harness.m_control, true);

            for (uint32_t sysId : { 0x001U, 0x1B3U }) {
                // a PDU held by the native modem pacing guard is dispatched once the guard has run out (750 ms)
                HostTestHooks::p25ClockData(*harness.m_control, 750U);
                buildUnitRegRequest(netId, sysId, 1001U, raw);
                REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
                p25::data::DataHeader header;
                uint8_t userData[p25::defines::P25_MAX_PDU_BLOCKS * p25::defines::P25_PDU_CONFIRMED_LENGTH_BYTES + 2U];
                ::memset(userData, 0x00U, sizeof(userData));
                REQUIRE(drainForPDU(*harness.m_control, header, userData));

                CHECK(header.getAMBTOpcode() == p25::defines::TSBKO::IOSP_U_REG);
                CHECK(header.getAMBTField8() == ((netId >> 12) & 0xFFU));
                CHECK(header.getAMBTField9() == ((netId >> 4) & 0xFFU));
                CHECK(header.getLLId() == 0x000000U);                               // Source Address ("No one")
                CHECK(userData[0U] == (uint8_t)(((netId & 0x0FU) << 4) | (sysId >> 8)));
                CHECK(userData[1U] == (sysId & 0xFFU));
                CHECK(userData[5U] == 0x02U);                                       // RV %10 REG_DENY
                CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);
                CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, 9000000U));
                CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));
            }
        }
    }

    SECTION("Protected_Group_Affiliation_Refused") {
        REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, {}, 9000000U, 9000010U));
        HostTestHooks::p25SetRoamingAllowUnverified(*harness.m_control, true);
        const uint32_t wuid = registerUnit(harness, 0xBB800U, 0x002U, 1001U);
        REQUIRE(wuid == 9000000U);
        drainTSBKs(*harness.m_control);

        // a group homed in the range is refused whether or not the map is strict
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(wuid, 0xBEE00U, 0x002U, 500U)));
        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<ExtGroupAffRsp> rsps;
        drainFrames(*harness.m_control, tsbks, rsps);
        REQUIRE(rsps.size() == 1U);
        CHECK(rsps[0U].response == p25::defines::ResponseCode::REFUSED);
        CHECK(rsps[0U].netId == 0xBEE00U);
        CHECK(rsps[0U].dstId == 0U);
        CHECK_FALSE(HostTestHooks::p25IsGroupAff(*harness.m_control, wuid, 500U));
    }
}

TEST_CASE("P25 roaming admits SUs of another WACN as roamers", "[p25][host][roaming][wacn]")
{
    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, false, 0U, 1U, false, false, true);
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    // registers a unit and reads the Source Address and RV of the U_REG_RSP, extended for an SU of another WACN
    auto reg = [&](uint32_t netId, uint32_t sysId, uint32_t unitId, uint32_t& address, uint8_t& rv, bool& extended) {
        // a PDU held by the native modem pacing guard is dispatched once the guard has run out (750 ms)
        HostTestHooks::p25ClockData(*harness.m_control, 750U);
        buildUnitRegRequest(netId, sysId, unitId, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        p25::data::DataHeader header;
        uint8_t userData[p25::defines::P25_MAX_PDU_BLOCKS * p25::defines::P25_PDU_CONFIRMED_LENGTH_BYTES + 2U];
        ::memset(userData, 0x00U, sizeof(userData));
        uint8_t rsp[p25::defines::P25_TSBK_LENGTH_BYTES];
        bool pduSeen = false;
        if (netId != 0xBB800U) {
            REQUIRE(drainForPDU(*harness.m_control, header, userData));
            extended = true;
            address = header.getLLId();
            rv = userData[5U] & 0x03U;
            return;
        }

        REQUIRE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_U_REG, rsp, pduSeen));
        extended = false;
        address = getUint24(rsp, 7U);
        rv = (rsp[2U] >> 4) & 0x03U;
    };

    uint32_t address = 0U;
    uint8_t rv = 0xFFU;
    bool extended = false;

    SECTION("Site_System_ID_Of_Another_WACN_Is_A_Roamer") {
        // the Unit ID of a Home SU of this site is also registered, so the two must not be confused
        prepareRoaming(harness, true, {});
        reg(0xBB800U, 0x001U, 1001U, address, rv, extended);
        CHECK(address == 1001U);
        reg(0x12345U, 0x001U, 1001U, address, rv, extended);
        CHECK(extended);
        CHECK(rv == p25::defines::ResponseCode::FAIL);
        CHECK(address == 9000000U);
        CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));
        CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, 9000000U));
    }

    SECTION("System_List_Names_Systems_Of_Another_WACN") {
        // 12345.002 is listed; BB800.002 (this WACN) and 54321.002 are not
        prepareRoaming(harness, true, { 0x12345002U, 0x003U });
        reg(0xBB800U, 0x002U, 1001U, address, rv, extended);
        CHECK_FALSE(extended);
        CHECK(rv == p25::defines::ResponseCode::DENY);
        reg(0x54321U, 0x002U, 1002U, address, rv, extended);
        CHECK(rv == p25::defines::ResponseCode::DENY);
        CHECK(address == 0U);
        reg(0x12345U, 0x003U, 1003U, address, rv, extended);
        CHECK(rv == p25::defines::ResponseCode::DENY);
        reg(0x12345U, 0x002U, 1004U, address, rv, extended);
        CHECK(rv == p25::defines::ResponseCode::FAIL);
        CHECK(address == 9000000U);
        reg(0xBB800U, 0x003U, 1005U, address, rv, extended);
        CHECK_FALSE(extended);
        CHECK(rv == p25::defines::ResponseCode::FAIL);
        CHECK(address == 9000001U);
    }

    SECTION("Deregistration_Acknowledges_The_Foreign_SUID") {
        prepareRoaming(harness, true, {});
        HostTestHooks::p25InstallUnitDeregCallback(*harness.m_control);
        reg(0x12345U, 0x002U, 1001U, address, rv, extended);
        REQUIRE(address == 9000000U);

        // U_DE_REG_ACK (TIA-102.AABC-E Figure 6.2.22-1): octets 3-5 WACN ID and System ID b11-b8, 6 System ID b7-b0,
        //  7-9 Source ID
        buildUnitDeregRequest(0x12345U, 0x002U, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* ack = findTSBK(tsbks, p25::defines::TSBKO::OSP_U_DEREG_ACK);
        REQUIRE(ack != nullptr);
        const uint8_t expected[7U] = { 0x12U, 0x34U, 0x50U, 0x02U, 0x00U, 0x03U, 0xE9U };
        for (uint32_t i = 0U; i < 7U; i++) {
            INFO("octet " << (i + 3U));
            CHECK((*ack)[3U + i] == expected[i]);
        }
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, 9000000U));
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);
    }
}

TEST_CASE("P25 roaming registration skips the RID ACL", "[p25][host][roaming][acl]")
{
    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, false, 0U, 1U, false, false, true, true);
    harness.m_ridLookup.addEntry(1001U, true, "home 1001");
    prepareRoaming(harness, true, {});
    HostTestHooks::p25SetInhibitUnauth(*harness.m_control, true);

    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    // a roaming SU is not in this system's RID ACL
    buildUnitRegRequest(0xBB800U, 0x002U, 1005U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
    const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
    REQUIRE(rsp != nullptr);
    CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::FAIL);
    CHECK(getUint24(rsp->data(), 7U) == 9000000U);
    CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_EXT_FNCT) == nullptr);

    // control: a Home SU missing from the ACL is still refused and inhibited
    buildUnitRegRequest(0xBB800U, 0x001U, 1006U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    tsbks = drainTSBKs(*harness.m_control);
    rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
    REQUIRE(rsp != nullptr);
    CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::REFUSED);
    CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_EXT_FNCT) != nullptr);
}

TEST_CASE("P25 automatic inhibit on a denial never targets a roaming SU", "[p25][host][roaming][acl][inhibit]")
{
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, false, 0U, 1U, false, false, true, true);
    harness.m_ridLookup.addEntry(1001U, true, "home 1001");
    prepareRoaming(harness, true, {});
    HostTestHooks::p25SetInhibitUnauth(*harness.m_control, true);

    // roaming SU $BB800.$002.1005 holds WUID 9000000 here
    REQUIRE(registerUnit(harness, 0xBB800U, 0x002U, 1005U) == 9000000U);
    drainTSBKs(*harness.m_control);

    SECTION("Own_Unit_Outside_The_RID_ACL_Still_Inhibited") {
        // EXT_FNCT_CMD abbreviated (AABC-E 6.2.6.1): $A4, MFID $00, inhibit $007F, argument the FNE $FFFFFC, target 1006
        //  ($0003EE), CRC computed independently; the bytes the host sent before
        HostTestHooks::p25DenialInhibit(*harness.m_control, 1006U);
        const std::vector<uint8_t> expected = { 0xA4U, 0x00U, 0x00U, 0x7FU, 0xFFU, 0xFFU, 0xFCU, 0x00U, 0x03U, 0xEEU, 0x16U, 0xA7U };
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* inhibit = findTSBK(tsbks, TSBKO::IOSP_EXT_FNCT);
        REQUIRE(inhibit != nullptr);
        CHECK(*inhibit == expected);
    }

    SECTION("Own_Unit_Not_Inhibited_With_The_Option_Off") {
        HostTestHooks::p25SetInhibitUnauth(*harness.m_control, false);
        HostTestHooks::p25DenialInhibit(*harness.m_control, 1006U);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::IOSP_EXT_FNCT) == nullptr);
    }

    SECTION("Roamer_Holding_A_WUID_Not_Inhibited") {
        HostTestHooks::p25DenialInhibit(*harness.m_control, 9000000U);
        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<AiredAMBT> ambts;
        drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_EXT_FNCT) == nullptr);
        CHECK(ambts.empty());
    }

    SECTION("Lapsed_Pool_WUID_Not_Inhibited") {
        HostTestHooks::p25DenialInhibit(*harness.m_control, 9000005U);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::IOSP_EXT_FNCT) == nullptr);
    }

    SECTION("Configured_Range_Not_Inhibited_Where_Roaming_Is_Off") {
        // a site with roaming off keeps no pool, but the range it is configured with is still a roaming unit's: it cannot
        //  tell a visitor of another site from an unauthorized own unit there
        REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, false, {}, 9000000U, 9000010U));
        HostTestHooks::p25DenialInhibit(*harness.m_control, 9000005U);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::IOSP_EXT_FNCT) == nullptr);

        // the range's ends, and an own unit outside it, which is inhibited as before
        HostTestHooks::p25DenialInhibit(*harness.m_control, 9000000U);
        HostTestHooks::p25DenialInhibit(*harness.m_control, 9000010U);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::IOSP_EXT_FNCT) == nullptr);
        HostTestHooks::p25DenialInhibit(*harness.m_control, 8999999U);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::IOSP_EXT_FNCT) != nullptr);
        HostTestHooks::p25DenialInhibit(*harness.m_control, 9000011U);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::IOSP_EXT_FNCT) != nullptr);
    }

    SECTION("No_Configured_Range_Own_Unit_Inhibited_Where_Roaming_Is_Off") {
        REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, false, {}, 0U, 0U));
        HostTestHooks::p25DenialInhibit(*harness.m_control, 9000005U);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::IOSP_EXT_FNCT) != nullptr);
    }

    SECTION("Voice_From_A_Lapsed_Pool_WUID_Denied_Without_Inhibit") {
        // before the fix a roamer keying up under a WUID this site no longer holds was denied and inhibited, since a
        //  pool WUID is never in the RID ACL
        uint8_t frame[P25_LDU_FRAME_LENGTH_BYTES + 2U];
        buildP25RFFrame(CAL_P25_LDU1_1K, frame);
        p25::lc::LC lc;
        REQUIRE(lc.decodeLDU1(frame + 2U));
        lc.setSrcId(9000005U);
        lc.encodeLDU1(frame + 2U);
        HostTestHooks::p25StampRFFrameNID(*harness.m_control, frame, DUID::LDU1);
        CHECK_FALSE(harness.m_control->processFrame(frame, sizeof(frame)));

        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, TSBKO::OSP_DENY_RSP) != nullptr);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_EXT_FNCT) == nullptr);
    }

    SECTION("Voice_From_An_Own_Unit_Outside_The_RID_ACL_Still_Inhibited") {
        uint8_t frame[P25_LDU_FRAME_LENGTH_BYTES + 2U];
        buildP25RFFrame(CAL_P25_LDU1_1K, frame);
        p25::lc::LC lc;
        REQUIRE(lc.decodeLDU1(frame + 2U));
        lc.setSrcId(1006U);
        lc.encodeLDU1(frame + 2U);
        HostTestHooks::p25StampRFFrameNID(*harness.m_control, frame, DUID::LDU1);
        CHECK_FALSE(harness.m_control->processFrame(frame, sizeof(frame)));

        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, TSBKO::OSP_DENY_RSP) != nullptr);
        const std::vector<uint8_t>* inhibit = findTSBK(tsbks, TSBKO::IOSP_EXT_FNCT);
        REQUIRE(inhibit != nullptr);
        CHECK(getUint24(inhibit->data(), 7U) == 1006U);
    }
}

TEST_CASE("P25 unit registration and de-registration with roaming off match the pre-roaming behavior", "[p25][host][roaming][off]")
{
    const TSBKSiteDataGuard siteDataGuard;
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    P25HostHarness harness(true, true, localPort, 1U, false, false, true, true);
    harness.m_ridLookup.addEntry(1001U, true, "home 1001");
    harness.network()->activateForTest();
    prepareRoaming(harness, false, {});
    HostTestHooks::p25SetInhibitUnauth(*harness.m_control, true);

    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    SECTION("Foreign_WACN_With_Site_System_ID_Accepted") {
        // the WACN was never examined before roaming
        buildUnitRegRequest(0x12345U, 0x001U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::ACCEPT);
        CHECK(((((uint32_t)(*rsp)[2U] & 0x0FU) << 8) | (*rsp)[3U]) == 0x001U);
        CHECK(getUint24(rsp->data(), 4U) == 1001U);
        CHECK(getUint24(rsp->data(), 7U) == 1001U);
        CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));
        CHECK(harness.network()->announcedIds().size() == 1U);                      // announced to the FNE
    }

    SECTION("Foreign_System_ID_Denied_With_Site_System_ID_And_Requester_Address") {
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);
        CHECK(((((uint32_t)(*rsp)[2U] & 0x0FU) << 8) | (*rsp)[3U]) == 0x001U);
        CHECK(getUint24(rsp->data(), 4U) == 1001U);
        CHECK(getUint24(rsp->data(), 7U) == 1001U);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_EXT_FNCT) == nullptr);      // a listed RID is not inhibited
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));
    }

    SECTION("Foreign_System_ID_Unlisted_RID_Refused_And_Inhibited") {
        buildUnitRegRequest(0xBB800U, 0x002U, 1005U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::REFUSED);
        CHECK(((((uint32_t)(*rsp)[2U] & 0x0FU) << 8) | (*rsp)[3U]) == 0x001U);
        CHECK(getUint24(rsp->data(), 4U) == 1005U);
        CHECK(getUint24(rsp->data(), 7U) == 1005U);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_EXT_FNCT) != nullptr);      // automatic inhibit
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, 1005U));
    }

    SECTION("Foreign_System_ID_With_LLA_Requirement_Demands_Authentication") {
        HostTestHooks::p25SetRequireLLAForReg(*harness.m_control, true);
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        uint8_t rsp[p25::defines::P25_TSBK_LENGTH_BYTES];
        bool pduSeen = false;
        // no registration response is sent; the host defers to LLA (the LLA keys are requested from the FNE)
        CHECK_FALSE(drainForTSBK(*harness.m_control, p25::defines::TSBKO::IOSP_U_REG, rsp, pduSeen));
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));
    }

    SECTION("Foreign_System_ID_Deregistration_Releases_The_Unit_ID") {
        buildUnitRegRequest(0xBB800U, 0x001U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        REQUIRE(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));

        buildUnitDeregRequest(0xBB800U, 0x002U, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* ack = findTSBK(tsbks, p25::defines::TSBKO::OSP_U_DEREG_ACK);
        REQUIRE(ack != nullptr);
        CHECK(getUint24(ack->data(), 7U) == 1001U);
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));
    }

    SECTION("Foreign_System_ID_Deregistration_From_Unlisted_RID_Denied_And_Inhibited") {
        buildUnitDeregRequest(0xBB800U, 0x002U, 1005U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::OSP_U_DEREG_ACK) == nullptr);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::OSP_DENY_RSP) != nullptr);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_EXT_FNCT) != nullptr);
    }
}

TEST_CASE("P25 roaming registration does not refresh a same-numbered Home SU", "[p25][host][roaming][registration][timer]")
{
    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, false, 0U, 1U, false, false, true);
    prepareRoaming(harness, true, {});
    HostTestHooks::p25InstallUnitDeregCallback(*harness.m_control);
    HostTestHooks::p25SetUnitRegTimeout(*harness.m_control, 10U);

    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
    HostTestHooks::p25ClockSiteData(*harness.m_control, 6000U);
    REQUIRE(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));

    // the roaming SU's ACK_RSP_FNE must not restart Home SU 1001's registration timer
    REQUIRE(registerUnit(harness, 0xBB800U, 0x002U, 1001U) == 9000000U);
    HostTestHooks::p25ClockSiteData(*harness.m_control, 5000U);

    CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));
    CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, 9000000U));
}

/**
 * @brief Prepares a networked trunking harness whose FNE link negotiated P25 roaming.
 * @param harness Harness (built with a network and duplex).
 * @param allowUnverified roamingAllowUnverified.
 */
static void prepareMobility(P25HostHarness& harness, bool allowUnverified = false)
{
    harness.network()->activateForTest();
    harness.network()->activateRoamingForTest(0xBB800U, 0x001U);
    prepareRoaming(harness, true, {}, 9000010U, allowUnverified);
    HostTestHooks::p25InstallUnitDeregCallback(*harness.m_control);
}

/**
 * @brief Counts captured ROAMING writes of a sub-function.
 * @param harness Harness.
 * @param subFunc ROAMING sub-function.
 * @returns size_t Count.
 */
static size_t countRoamingWrites(P25HostHarness& harness, uint8_t subFunc)
{
    size_t count = 0U;
    for (const auto& write : harness.network()->roamingWrites()) {
        if (write.subFunc == subFunc) {
            ++count;
        }
    }
    return count;
}

/**
 * @brief Decodes the last captured ROAMING write of a sub-function (REQUIREs one exists).
 * @param harness Harness.
 * @param subFunc ROAMING sub-function.
 * @returns network::roaming::RoamingMessage Decoded message.
 */
static network::roaming::RoamingMessage lastRoamingWrite(P25HostHarness& harness, uint8_t subFunc)
{
    const auto& writes = harness.network()->roamingWrites();
    for (auto it = writes.rbegin(); it != writes.rend(); ++it) {
        if (it->subFunc == subFunc) {
            network::roaming::RoamingMessage msg;
            REQUIRE(network::roaming::P25Roaming::decode(subFunc, it->data.data(), (uint32_t)it->data.size(), msg) ==
                network::roaming::RoamDecode::OK);
            return msg;
        }
    }
    FAIL("no matching ROAMING write");
    return network::roaming::RoamingMessage();
}

/**
 * @brief Delivers a ROAMING message to the host as if received from its FNE.
 * @param harness Harness.
 * @param msg Message.
 */
static void injectRoaming(P25HostHarness& harness, const network::roaming::RoamingMessage& msg)
{
    uint8_t buffer[network::roaming::MSG_ROAM_ANY_MAX_LEN];
    const uint32_t length = network::roaming::P25Roaming::encode(msg, buffer, sizeof(buffer));
    REQUIRE(length > 0U);
    harness.network()->injectRoamingForTest(msg.subFunc, std::vector<uint8_t>(buffer, buffer + length));
}

/**
 * @brief Answers the last Serving Registration the host sent.
 * @param harness Harness.
 * @param result Result code.
 * @param access Access value.
 * @param flags Flags.
 */
static void answerServingRegistration(P25HostHarness& harness, uint8_t result,
    uint8_t access = network::roaming::RoamAccess::FULL, uint8_t flags = 0x00U)
{
    const network::roaming::RoamingMessage reg = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_REG);
    network::roaming::RoamingMessage rsp;
    rsp.subFunc = network::NET_SUBFUNC::ROAM_SERVING_REG_RSP;
    rsp.txnId = reg.txnId;
    rsp.suid = reg.suid;
    rsp.result = result;
    rsp.expires = network::roaming::ROAM_DEFAULT_EXPIRES;
    rsp.access = access;
    rsp.flags = flags;
    injectRoaming(harness, rsp);
}

/**
 * @brief Registers SU $BB800.$002.unitId through a successful home answer and returns its WUID.
 * @param harness Harness prepared by prepareMobility().
 * @param unitId SUID Unit ID.
 * @returns uint32_t Assigned WUID.
 */
static uint32_t registerRoamer(P25HostHarness& harness, uint32_t unitId)
{
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    buildUnitRegRequest(0xBB800U, 0x002U, unitId, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    drainTSBKs(*harness.m_control);
    answerServingRegistration(harness, network::roaming::RoamResult::SUCCESS);

    std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
    const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
    REQUIRE(rsp != nullptr);
    REQUIRE((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::ACCEPT);
    return getUint24(rsp->data(), 7U);
}

TEST_CASE("P25 roaming Serving Registration through the home system", "[p25][host][roaming][mobility]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    const SUID roamer = { 0xBB800U, 0x002U, 1001U };

    SECTION("ACK_RSP_FNE_Is_Queued_With_One_Serving_Registration") {
        prepareMobility(harness);
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));

        // ACK_RSP_FNE AIV=1/EX=1 to the SUID, queued in the same pass (TIA-102.AABC-D Figure 6.2.1-2)
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* ack = findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP);
        REQUIRE(ack != nullptr);
        const uint8_t expected[8U] = { 0xECU, 0xBBU, 0x80U, 0x00U, 0x02U, 0x00U, 0x03U, 0xE9U };
        for (uint32_t i = 0U; i < 8U; i++) {
            INFO("octet " << (i + 2U));
            CHECK((*ack)[i + 2U] == expected[i]);
        }
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG) == nullptr);

        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        const RoamingMessage reg = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_REG);
        CHECK(reg.hopCount == ROAM_DEFAULT_HOP_COUNT);
        CHECK(reg.suid == roamer);
        CHECK(reg.serving == RfssIdentity{ 0xBB800U, 0x001U, 0x01U });
        CHECK(reg.presence == RoamPresence::CONFIRMED);

        // a retry while pending gets ACK_RSP_FNE only
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP) != nullptr);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG) == nullptr);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
    }

    SECTION("ACK_RSP_FNE_For_A_Roamer_Even_With_AckRequests_Off") {
        prepareMobility(harness);
        HostTestHooks::p25SetAckTSBKRequests(*harness.m_control, false);

        // a Home SU keeps today's behavior: no ACK_RSP_FNE when ackRequests is off
        buildUnitRegRequest(0xBB800U, 0x001U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP) == nullptr);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG) != nullptr);

        // a roaming SU waits for its home, so it is always acknowledged (TIA-102.AABD-B 4.1.3)
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP) != nullptr);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG) == nullptr);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 1U);

        // an immediate FAILED answer (no roaming link) still follows the ACK_RSP_FNE in the same pass
        harness.network()->deactivateRoamingForTest();
        buildUnitRegRequest(0xBB800U, 0x002U, 1002U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        tsbks = drainTSBKs(*harness.m_control);
        // immediate TSDUs are queued redundantly, so compare the first occurrence of each
        REQUIRE_FALSE(tsbks.empty());
        CHECK((tsbks.front()[0U] & 0x3FU) == p25::defines::TSBKO::IOSP_ACK_RSP);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
    }

    SECTION("Locally_Denied_Roamer_Is_Answered_As_Before") {
        prepareMobility(harness);
        HostTestHooks::p25SetAckTSBKRequests(*harness.m_control, false);

        // home System ID not permitted: REG_DENY only, with no ACK_RSP_FNE while ackRequests is off
        prepareRoaming(harness, true, { 0x003U }, 9000010U, false);
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP) == nullptr);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);

        // roaming WUID pool exhausted: likewise REG_DENY only
        prepareRoaming(harness, true, {}, 9000000U, false);
        const p25::lookups::P25WuidLookup::SUID other = { 0xBB800U, 0x002U, 2002U };
        REQUIRE(HostTestHooks::p25WuidLookup(*harness.m_control)->allocate(other) == 9000000U);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP) == nullptr);
        rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);

        // with ackRequests on, a locally denied roamer is acknowledged as before this change
        HostTestHooks::p25SetAckTSBKRequests(*harness.m_control, true);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP) != nullptr);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG) != nullptr);
        CHECK(harness.network()->roamingWrites().empty());
    }

    SECTION("Home_Answers_Use_The_Standard_MFID") {
        prepareMobility(harness);

        // the last RF TSBK may carry another SU's MFID; an answer from the home must not inherit it
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        HostTestHooks::p25SetLastMFId(*harness.m_control, p25::defines::MFG_MOT);
        answerServingRegistration(harness, RoamResult::SUCCESS, RoamAccess::FULL, ROAM_FLAG_RADIO_INHIBITED);
        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<AiredAMBT> ambts;
        drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((*rsp)[1U] == p25::defines::MFG_STANDARD);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::ACCEPT);
        // a roamer is inhibited by the extended EXT_FNCT CMD: header target address the WUID, source WACN b19-b4;
        //  data octets 0-1 source WACN b3-b0 and System ID, 2-3 function ($007F inhibit), 4-6 argument (the FNE)
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_EXT_FNCT) == nullptr);
        const AiredAMBT* ext = findAMBT(ambts, p25::defines::TSBKO::IOSP_EXT_FNCT);
        REQUIRE(ext != nullptr);
        REQUIRE(ext->data.size() >= 8U);
        CHECK(ext->header.getMFId() == p25::defines::MFG_STANDARD);
        CHECK(ext->header.getOutbound());
        CHECK(ext->header.getBlocksToFollow() == 1U);
        CHECK(ext->header.getLLId() == 9000000U);
        CHECK(ext->header.getAMBTField8() == 0xBBU);
        CHECK(ext->header.getAMBTField9() == 0x80U);
        CHECK(ext->data[0U] == 0x00U);
        CHECK(ext->data[1U] == 0x01U);
        CHECK(ext->data[2U] == 0x00U);
        CHECK(ext->data[3U] == 0x7FU);
        CHECK(getUint24(ext->data.data(), 4U) == p25::defines::WUID_FNE);

        // a home failure code
        buildUnitRegRequest(0xBB800U, 0x002U, 1002U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        HostTestHooks::p25SetLastMFId(*harness.m_control, p25::defines::MFG_MOT);
        answerServingRegistration(harness, RoamResult::MME_SU_REG_DISALLOWED);
        tsbks = drainTSBKs(*harness.m_control);
        rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((*rsp)[1U] == p25::defines::MFG_STANDARD);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 1U);     // only the accepted roamer

        // a FAILED outcome admitted unverified
        HostTestHooks::p25SetRoamingAllowUnverified(*harness.m_control, true);
        buildUnitRegRequest(0xBB800U, 0x002U, 1003U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        HostTestHooks::p25SetLastMFId(*harness.m_control, p25::defines::MFG_MOT);
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_DEFAULT_HOME_TIMEOUT_MS);
        tsbks = drainTSBKs(*harness.m_control);
        rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((*rsp)[1U] == p25::defines::MFG_STANDARD);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::FAIL);
    }

    SECTION("Held_Inhibited_Roamer_Is_Inhibited_Again_On_Reaccept") {
        prepareMobility(harness);
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        answerServingRegistration(harness, RoamResult::SUCCESS, RoamAccess::EMERGENCY_ONLY, ROAM_FLAG_RADIO_INHIBITED);
        drainTSBKs(*harness.m_control);
        const size_t announced = harness.network()->announcedSuids().size();
        CHECK(announced == 1U);

        // the link is down, so the held roamer is re-accepted from its stored profile (AABD 13.3)
        harness.network()->deactivateRoamingForTest();
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<AiredAMBT> ambts;
        drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
        const std::vector<uint8_t>* accept = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(accept != nullptr);
        CHECK((((*accept)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::ACCEPT);
        CHECK(getUint24(accept->data(), 7U) == 9000000U);
        // the inhibit is the extended EXT_FNCT CMD addressed to the WUID
        const AiredAMBT* inhibit = findAMBT(ambts, p25::defines::TSBKO::IOSP_EXT_FNCT);
        REQUIRE(inhibit != nullptr);
        REQUIRE(inhibit->data.size() >= 8U);
        CHECK(inhibit->header.getMFId() == p25::defines::MFG_STANDARD);
        CHECK(inhibit->header.getLLId() == 9000000U);
        CHECK(inhibit->data[3U] == 0x7FU);
        CHECK(inhibit->tsbksBefore > (size_t)(accept - tsbks.data()));
        p25::RoamingClient::Profile held;
        REQUIRE(HostTestHooks::p25RoamingClient(*harness.m_control)->roamerProfile(roamer, held));
        CHECK(held.access == RoamAccess::EMERGENCY_ONLY);
        REQUIRE(harness.network()->announcedSuids().size() == announced + 1U);
        CHECK(harness.network()->announcedSuids().back() == roamer);
    }

    SECTION("Access_None_Denies_And_Deregisters_At_The_Home") {
        prepareMobility(harness);
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        answerServingRegistration(harness, RoamResult::SUCCESS, RoamAccess::NONE);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);
        CHECK(getUint24(rsp->data(), 7U) == 0U);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);
    }

    SECTION("Timeout_Denies_Then_Holds_Off_For_RetryTime") {
        prepareMobility(harness);
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);

        HostTestHooks::p25ClockU2U(*harness.m_control, 4999U);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), p25::defines::TSBKO::IOSP_U_REG) == nullptr);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1U);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);

        // inside RetryTime the FAILED policy answers at once with no new upstream request; the two writes are the
        //  request and the one retransmission the single 4999 ms clock step allows
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        tsbks = drainTSBKs(*harness.m_control);
        rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 2U);

        HostTestHooks::p25ClockU2U(*harness.m_control, 10000U);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 3U);
    }

    SECTION("Timeout_With_RoamingAllowUnverified_Answers_REG_FAIL") {
        prepareMobility(harness, true);
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        HostTestHooks::p25ClockU2U(*harness.m_control, 5000U);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::FAIL);
        CHECK(getUint24(rsp->data(), 7U) == 9000000U);
        CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, 9000000U));
    }

    SECTION("Late_Success_After_Denial_Sends_Serving_Deregistration") {
        prepareMobility(harness);
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        HostTestHooks::p25ClockU2U(*harness.m_control, 5000U);
        drainTSBKs(*harness.m_control);

        answerServingRegistration(harness, RoamResult::SUCCESS);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), p25::defines::TSBKO::IOSP_U_REG) == nullptr);
    }

    SECTION("Link_Loss_While_Pending_Denies") {
        prepareMobility(harness);
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);

        // no answer can arrive without a roaming link, so the next clock completes the request as FAILED
        harness.network()->deactivateRoamingForTest();
        HostTestHooks::p25ClockU2U(*harness.m_control, 1U);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);
    }

    SECTION("Timer_Refresh_Changes_Nothing_On_Air") {
        prepareMobility(harness);
        const uint32_t wuid = registerRoamer(harness, 1001U);
        const uint32_t refreshMs = (ROAM_DEFAULT_EXPIRES * 1000U * ROAM_REFRESH_PERCENT) / 100U;

        // a successful refresh keeps the roamer with no on-air message and no Serving Deregistration
        HostTestHooks::p25ClockU2U(*harness.m_control, refreshMs);
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_REG).presence == RoamPresence::NOT_CONFIRMED);
        answerServingRegistration(harness, RoamResult::SUCCESS);
        CHECK(drainTSBKs(*harness.m_control).empty());
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
        CHECK(HostTestHooks::p25RoamingClient(*harness.m_control)->isRoamer(roamer));

        // a refresh that times out keeps the roamer and its WUID, again with nothing on air
        HostTestHooks::p25ClockU2U(*harness.m_control, refreshMs);
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 3U);
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_DEFAULT_HOME_TIMEOUT_MS);
        CHECK(drainTSBKs(*harness.m_control).empty());
        CHECK(HostTestHooks::p25RoamingClient(*harness.m_control)->isRoamer(roamer));
        CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, wuid));
    }

    SECTION("Held_Roamer_Is_Not_Denied_Inside_RetryTime") {
        prepareMobility(harness);
        const uint32_t wuid = registerRoamer(harness, 1001U);
        const uint32_t refreshMs = (ROAM_DEFAULT_EXPIRES * 1000U * ROAM_REFRESH_PERCENT) / 100U;
        HostTestHooks::p25ClockU2U(*harness.m_control, refreshMs);
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_DEFAULT_HOME_TIMEOUT_MS);
        drainTSBKs(*harness.m_control);
        const size_t sent = countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG);

        // the failed refresh starts RetryTime, but the SU is still held by its home: it keeps its WUID
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::ACCEPT);
        CHECK(getUint24(rsp->data(), 7U) == wuid);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == sent);
        CHECK(HostTestHooks::p25RoamingClient(*harness.m_control)->isRoamer(roamer));
        CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, wuid));
    }

    SECTION("Standalone_Host_Follows_The_FAILED_Policy") {
        P25HostHarness standalone(true, false, 0U, 1U, false, false, true);
        prepareRoaming(standalone, true, {}, 9000010U, false);
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*standalone.m_control, raw));
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*standalone.m_control);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);

        HostTestHooks::p25SetRoamingAllowUnverified(*standalone.m_control, true);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*standalone.m_control, raw));
        tsbks = drainTSBKs(*standalone.m_control);
        rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::FAIL);
    }
}

static void buildLocRegRequest(uint32_t srcId, uint16_t groupId, uint8_t* raw);

/**
 * @brief Answers the last Serving Registration the host sent with success and a system WUID, as an FNE that assigns
 *  the site's roaming WUIDs does.
 * @param harness Harness.
 * @param wuid System WUID.
 */
static void answerServingRegistrationWithWuid(P25HostHarness& harness, uint32_t wuid)
{
    const network::roaming::RoamingMessage reg = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_REG);
    network::roaming::RoamingMessage rsp;
    rsp.subFunc = network::NET_SUBFUNC::ROAM_SERVING_REG_RSP;
    rsp.txnId = reg.txnId;
    rsp.suid = reg.suid;
    rsp.result = network::roaming::RoamResult::SUCCESS;
    rsp.expires = network::roaming::ROAM_DEFAULT_EXPIRES;
    rsp.access = network::roaming::RoamAccess::FULL;
    rsp.hasWuid = true;
    rsp.wuid = wuid;
    injectRoaming(harness, rsp);
}

TEST_CASE("P25 roaming SU told by the FNE to retry later gets no answer on air and is served on its own retry",
    "[p25][host][roaming][mobility][wuid][holdoff]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareMobility(harness);
    harness.network()->activateUnitCallForTest();
    harness.network()->activateSystemWuidForTest();
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    const SUID roamer = { 0xBB800U, 0x002U, 1001U };

    SECTION("Unit_Registration") {
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP) != nullptr);
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 1U);

        // the FNE is inside its start-up WUID hold-off: no U_REG_RSP of any kind, the SU keeps its ACK_RSP_FNE
        answerServingRegistration(harness, RoamResult::DVM_RETRY_LATER, RoamAccess::NONE);
        tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG) == nullptr);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP) == nullptr);
        CHECK_FALSE(HostTestHooks::p25RoamingClient(*harness.m_control)->isRoamer(roamer));
        CHECK_FALSE(HostTestHooks::p25RoamingClient(*harness.m_control)->isPending(roamer));

        // the SU's own retry at once is acknowledged and asked of the FNE again, not denied by the RetryTime rule
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP) != nullptr);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG) == nullptr);
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 2U);

        // after the hold-off the FNE relays it and assigns the WUID: REG_ACCEPT
        answerServingRegistrationWithWuid(harness, 9000003U);
        tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::ACCEPT);
        CHECK(getUint24(rsp->data(), 7U) == 9000003U);
        CHECK(HostTestHooks::p25IsUnitReg(*harness.m_control, 9000003U));
    }

    SECTION("An_Unreachable_Home_Is_Still_Denied") {
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        HostTestHooks::p25ClockU2U(*harness.m_control, 5000U);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);
    }

    SECTION("Location_Registration") {
        // the unit holds system WUID 9000004 from another site of the system; this site asks the FNE which unit it names
        buildLocRegRequest(9000004U, 1U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP) != nullptr);
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_WUID_QUERY) == 1U);

        RoamingMessage bound;
        bound.subFunc = network::NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP;
        bound.txnId = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_HOST_WUID_QUERY).txnId;
        bound.wuid = 9000004U;
        bound.result = RoamResult::SUCCESS;
        bound.suid = roamer;
        injectRoaming(harness, bound);
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_REG).presence == RoamPresence::CONFIRMED);

        // no LOC_REG_RSP and no U_REG_CMD: the unit keeps its ACK_RSP_FNE and retries its location registration
        answerServingRegistration(harness, RoamResult::DVM_RETRY_LATER, RoamAccess::NONE);
        tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::OSP_LOC_REG_RSP) == nullptr);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::OSP_U_REG_CMD) == nullptr);

        // its retry asks the FNE afresh
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP) != nullptr);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_WUID_QUERY) == 2U);
    }
}

/**
 * @brief Delivers a home-side ROAMING request (HOME_DEREG or QUERY) to the host.
 * @param harness Harness.
 * @param subFunc ROAMING sub-function.
 * @param suid Subject SUID.
 * @param txnId Transaction ID.
 * @param value Qualifier or query type.
 */
static void injectHomeRequest(P25HostHarness& harness, uint8_t subFunc, const network::roaming::SUID& suid, uint32_t txnId, uint8_t value)
{
    network::roaming::RoamingMessage msg;
    msg.subFunc = subFunc;
    msg.txnId = txnId;
    msg.suid = suid;
    msg.qualifier = value;
    msg.queryType = value;
    injectRoaming(harness, msg);
}

TEST_CASE("P25 roaming deregistration, refresh and query at the serving host", "[p25][host][roaming][mobility]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    const SUID roamer = { 0xBB800U, 0x002U, 1001U };
    prepareMobility(harness);

    SECTION("Home_Deregistration_Roamed_Is_Silent") {
        const uint32_t wuid = registerRoamer(harness, 1001U);
        injectHomeRequest(harness, network::NET_SUBFUNC::ROAM_HOME_DEREG, roamer, 0x51U, RoamQualifier::ROAMED);
        const RoamingMessage rsp = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_HOME_DEREG_RSP);
        CHECK(rsp.txnId == 0x51U);
        CHECK(rsp.result == RoamResult::SUCCESS);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), p25::defines::TSBKO::OSP_U_REG_CMD) == nullptr);
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, wuid));
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
    }

    SECTION("Home_Deregistration_Non_Roamed_Sends_U_REG_CMD") {
        // the last RF TSBK may carry another SU's MFID; a command driven by the home must not inherit it
        const uint32_t wuid = registerRoamer(harness, 1001U);
        HostTestHooks::p25SetLastMFId(*harness.m_control, p25::defines::MFG_MOT);
        injectHomeRequest(harness, network::NET_SUBFUNC::ROAM_HOME_DEREG, roamer, 0x52U, RoamQualifier::NON_ROAMED);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* cmd = findTSBK(tsbks, p25::defines::TSBKO::OSP_U_REG_CMD);
        REQUIRE(cmd != nullptr);
        CHECK((*cmd)[1U] == p25::defines::MFG_STANDARD);
        CHECK(getUint24(cmd->data(), 4U) == wuid);                                // Target Address
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_HOME_DEREG_RSP).result == RoamResult::SUCCESS);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
    }

    SECTION("Home_Site_Internal_Deregistration_Releases_A_Home_SU_Silently") {
        REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
        injectHomeRequest(harness, network::NET_SUBFUNC::ROAM_HOME_DEREG, SUID{ 0xBB800U, 0x001U, 1001U }, 0x54U, RoamQualifier::ROAMED);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_HOME_DEREG_RSP).result == RoamResult::SUCCESS);
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));
        CHECK(findTSBK(drainTSBKs(*harness.m_control), p25::defines::TSBKO::OSP_U_REG_CMD) == nullptr);
    }

    SECTION("U_DE_REG_REQ_Sends_Serving_Deregistration") {
        registerRoamer(harness, 1001U);
        buildUnitDeregRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
        const RoamingMessage dereg = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG);
        CHECK(dereg.suid == roamer);
        CHECK(dereg.serving == RfssIdentity{ 0xBB800U, 0x001U, 0x01U });
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);
        CHECK_FALSE(HostTestHooks::p25RoamingClient(*harness.m_control)->isRoamer(roamer));
    }

    SECTION("WUID_Expiry_Forgets_The_Roamer_So_Reregistration_Asks_The_Home") {
        HostTestHooks::p25SetUnitRegTimeout(*harness.m_control, 10U);
        const uint32_t wuid = registerRoamer(harness, 1001U);
        HostTestHooks::p25ClockSiteData(*harness.m_control, 11000U);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, wuid));
        CHECK_FALSE(HostTestHooks::p25RoamingClient(*harness.m_control)->isRoamer(roamer));
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);

        bool sawDereg = false;
        for (const auto& write : harness.network()->suidAnnouncements()) {
            sawDereg |= (write.subFunc == network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID && write.suid == roamer);
        }
        CHECK(sawDereg);

        // a fresh home registration, not the held-roamer re-accept
        drainTSBKs(*harness.m_control);
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_REG).presence == RoamPresence::CONFIRMED);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), p25::defines::TSBKO::IOSP_U_REG) == nullptr);
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);
    }

    SECTION("Timer_Refresh_Rejected_Releases_The_Roamer_Silently") {
        // MME_MUST_CONFIRM_SU_PRESENCE: the home records the SU at another serving RFSS
        const uint32_t wuid = registerRoamer(harness, 1001U);
        HostTestHooks::p25ClockU2U(*harness.m_control, 14400000U);
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
        drainTSBKs(*harness.m_control);
        answerServingRegistration(harness, RoamResult::MME_MUST_CONFIRM_SU_PRESENCE, RoamAccess::NONE);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG) == nullptr);
        CHECK(findTSBK(tsbks, p25::defines::TSBKO::OSP_U_REG_CMD) == nullptr);
        CHECK_FALSE(HostTestHooks::p25RoamingClient(*harness.m_control)->isRoamer(roamer));
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, wuid));
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
    }

    SECTION("Timer_Refresh_With_No_Access_Releases_The_Roamer_And_Deregisters") {
        const uint32_t wuid = registerRoamer(harness, 1001U);
        HostTestHooks::p25ClockU2U(*harness.m_control, 14400000U);
        drainTSBKs(*harness.m_control);
        answerServingRegistration(harness, RoamResult::SUCCESS, RoamAccess::NONE);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), p25::defines::TSBKO::IOSP_U_REG) == nullptr);
        CHECK_FALSE(HostTestHooks::p25RoamingClient(*harness.m_control)->isRoamer(roamer));
        CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, wuid));
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);

        // the home accepted the SU, so it must learn the SU is not served here
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG).suid == roamer);
    }

    SECTION("Pool_Filling_Between_Request_And_Answer_Denies_And_Deregisters") {
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        const RoamingMessage first = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_REG);

        // eleven other roamers take every WUID of the pool (9000000 - 9000010) while the first request waits
        for (uint32_t unitId = 2001U; unitId <= 2011U; unitId++) {
            registerRoamer(harness, unitId);
        }
        REQUIRE(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 11U);

        RoamingMessage rsp;
        rsp.subFunc = network::NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        rsp.txnId = first.txnId;
        rsp.suid = roamer;
        rsp.result = RoamResult::SUCCESS;
        rsp.expires = ROAM_DEFAULT_EXPIRES;
        rsp.access = RoamAccess::FULL;
        injectRoaming(harness, rsp);

        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(deny != nullptr);
        CHECK((((*deny)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);
        CHECK_FALSE(HostTestHooks::p25RoamingClient(*harness.m_control)->isRoamer(roamer));
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 11U);
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG).suid == roamer);
    }

    SECTION("General_Response_Rejecting_Serving_Registration_Is_REG_DENY") {
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        const RoamingMessage reg = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_REG);

        RoamingMessage gen;
        gen.subFunc = network::NET_SUBFUNC::ROAM_GEN_RSP;
        gen.txnId = reg.txnId;
        gen.rejectedSubFunc = network::NET_SUBFUNC::ROAM_SERVING_REG;
        gen.result = RoamResult::GEN_PROC_UNSUPPORTED;
        injectRoaming(harness, gen);

        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(deny != nullptr);
        CHECK((((*deny)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::DENY);
        CHECK_FALSE(HostTestHooks::p25RoamingClient(*harness.m_control)->isPending(roamer));
        CHECK_FALSE(HostTestHooks::p25RoamingClient(*harness.m_control)->isRoamer(roamer));
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
    }

    SECTION("SU_Refresh_Is_Confirmed_And_Answered_On_Air") {
        const uint32_t wuid = registerRoamer(harness, 1001U);
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_REG).presence == RoamPresence::CONFIRMED);
        answerServingRegistration(harness, RoamResult::SUCCESS);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::ACCEPT);
        CHECK(getUint24(rsp->data(), 7U) == wuid);
    }

    SECTION("Reconnect_Resynchronises_Held_Roamers") {
        registerRoamer(harness, 1001U);
        harness.network()->deactivateRoamingForTest();
        HostTestHooks::p25ClockU2U(*harness.m_control, 1U);
        harness.network()->activateRoamingForTest(0xBB800U, 0x001U);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1U);
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_REG).presence == RoamPresence::NOT_CONFIRMED);
    }

    SECTION("Forced_Query_Commands_Reregistration_Then_Deregisters") {
        const uint32_t wuid = registerRoamer(harness, 1001U);
        HostTestHooks::p25SetLastMFId(*harness.m_control, p25::defines::MFG_MOT);
        injectHomeRequest(harness, network::NET_SUBFUNC::ROAM_QUERY, roamer, 0x56U, RoamQueryType::FORCED);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* cmd = findTSBK(tsbks, p25::defines::TSBKO::OSP_U_REG_CMD);
        REQUIRE(cmd != nullptr);
        CHECK((*cmd)[1U] == p25::defines::MFG_STANDARD);
        CHECK(getUint24(cmd->data(), 4U) == wuid);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_QUERY_RSP).interested == 1U);

        HostTestHooks::p25ClockU2U(*harness.m_control, 5000U);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);
    }

    SECTION("Roamers_Are_Announced_By_SUID_Only") {
        const uint32_t wuid = registerRoamer(harness, 1001U);
        REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1002U) == 1002U);
        buildGroupAffRequest(wuid, 0x001U, 4001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        HostTestHooks::p25ClockSiteData(*harness.m_control, 76000U);

        bool sawReg = false;
        bool sawAffil = false;
        bool sawBulkReg = false;
        bool sawBulkAffil = false;
        for (const auto& write : harness.network()->suidAnnouncements()) {
            if (!(write.suid == roamer)) {
                continue;
            }
            sawReg |= (write.subFunc == network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID);
            sawAffil |= (write.subFunc == network::NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID && write.talkgroup == 4001U);
            sawBulkReg |= (write.subFunc == network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID);
            sawBulkAffil |= (write.subFunc == network::NET_SUBFUNC::ANNC_SUBFUNC_AFFILS_SUID && write.talkgroup == 4001U);
        }
        CHECK(sawReg);
        CHECK(sawAffil);
        CHECK(sawBulkReg);
        CHECK(sawBulkAffil);

        // a pool WUID never reaches the network as a bare ID
        for (uint32_t id : harness.network()->announcedIds()) {
            CHECK_FALSE(HostTestHooks::p25WuidLookup(*harness.m_control)->isPoolWuid(id));
        }
    }

    SECTION("Home_SUs_Are_Never_Announced_By_SUID") {
        REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1002U) == 1002U);
        buildUnitDeregRequest(0xBB800U, 0x001U, 1002U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        HostTestHooks::p25ClockSiteData(*harness.m_control, 76000U);
        CHECK(harness.network()->suidAnnouncements().empty());
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
    }

    SECTION("RF_Boundary_Translation_Rules") {
        const uint32_t wuid = registerRoamer(harness, 1001U);
        uint32_t target = 0U;
        CHECK(HostTestHooks::p25ResolveNetworkTarget(*harness.m_control, SUID{ 0xBB800U, 0x001U, 1001U }, target));
        CHECK(target == 1001U);
        CHECK(HostTestHooks::p25ResolveNetworkTarget(*harness.m_control, SUID{ 0U, 0U, 1001U }, target));
        CHECK(target == 1001U);
        CHECK(HostTestHooks::p25ResolveNetworkTarget(*harness.m_control, roamer, target));
        CHECK(target == wuid);
        CHECK_FALSE(HostTestHooks::p25ResolveNetworkTarget(*harness.m_control, SUID{ 0xBB800U, 0x002U, 1002U }, target));
        CHECK_FALSE(HostTestHooks::p25ResolveNetworkTarget(*harness.m_control, SUID{ 0xBB800U, 0x001U, 9000005U }, target));
    }
}

TEST_CASE("P25 controller detachNetwork drops the roaming callback and its network reference", "[p25][host][roaming][shutdown]")
{
    // Host::setState(HOST_STATE_QUIT) deletes the network while the P25 controller lives until ~Host;
    //  detachNetwork() must leave the controller with no reference into the network it is about to lose
    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true);
    REQUIRE(harness.network() != nullptr);

    // the roaming callback is installed only while roaming is in effect
    CHECK_FALSE(harness.network()->hasP25RoamingCallback());
    prepareRoaming(harness, true, {});
    REQUIRE(harness.network()->hasP25RoamingCallback());

    harness.m_control->detachNetwork();
    CHECK_FALSE(harness.network()->hasP25RoamingCallback());
    CHECK(HostTestHooks::p25Network(*harness.m_control) == nullptr);

    // destroy the network first, as Host does; the controller destructor must not touch it
    delete harness.m_network;
    harness.m_network = nullptr;
}

/**
 * @brief Builds an independently encoded extended Unit-to-Unit Voice Service Request or Answer Response
 *  (alternate multiple block trunking).
 * @param opcode IOSP_UU_VCH or IOSP_UU_ANS.
 * @param srcId Source Address (requesting or answering unit).
 * @param netId WACN ID of the target (request) or calling (response) unit.
 * @param sysId System ID of the target or calling unit.
 * @param unitId Unit ID of the target or calling unit.
 * @param response Answer response (IOSP_UU_ANS only).
 * @returns std::unique_ptr<p25::lc::AMBT> Decoded inbound AMBT.
 */
static std::unique_ptr<p25::lc::AMBT> buildExtendedUnitRequest(uint8_t opcode, uint32_t srcId, uint32_t netId, uint32_t sysId,
    uint32_t unitId, uint8_t response = 0U)
{
    // header 3-5 Source Address, 8 service options, 9 reserved (request) or answer response; data 0 reserved,
    //  1-3 (b7-b4) WACN ID, 3 (b3-b0)-4 System ID, 5-7 Unit ID
    p25::data::DataHeader header;
    header.setFormat(p25::defines::PDUFormatType::AMBT);
    header.setSAP(p25::defines::PDUSAP::TRUNK_CTRL);
    header.setMFId(p25::defines::MFG_STANDARD);
    header.setOutbound(false);
    header.setLLId(srcId);
    header.setBlocksToFollow(1U);
    header.setAMBTOpcode(opcode);
    header.setAMBTField8(0x00U);
    header.setAMBTField9(response);

    uint8_t raw[p25::defines::P25_PDU_UNCONFIRMED_LENGTH_BYTES] = { 0U };
    raw[1U] = (uint8_t)((netId >> 12) & 0xFFU);
    raw[2U] = (uint8_t)((netId >> 4) & 0xFFU);
    raw[3U] = (uint8_t)(((netId & 0x0FU) << 4) | ((sysId >> 8) & 0x0FU));
    raw[4U] = (uint8_t)(sysId & 0xFFU);
    SET_UINT24(unitId, raw, 5U);

    p25::data::DataBlock blocks[1U];
    blocks[0U].setFormat(header);
    blocks[0U].setData(raw);

    std::unique_ptr<p25::lc::AMBT> ambt = p25::lc::tsbk::TSBKFactory::createAMBT(header, blocks);
    REQUIRE(ambt != nullptr);
    return ambt;
}

/**
 * @brief Builds the link control of a network message naming its units.
 * @param srcId Message header source.
 * @param dstId Message header destination.
 * @param netId WACN ID of the flagged units' home system.
 * @param sysId System ID of the flagged units' home system.
 * @returns p25::lc::LC Link control.
 */
static p25::lc::LC networkUnitLC(uint32_t srcId, uint32_t dstId, uint32_t netId, uint32_t sysId)
{
    p25::lc::LC lc;
    lc.setLCO(p25::defines::LCO::PRIVATE);
    lc.setGroup(false);
    lc.setSrcId(srcId);
    lc.setDstId(dstId);
    lc.setNetId(netId);
    lc.setSysId(sysId);
    return lc;
}

/**
 * @brief Prepares a control channel host for unit call control: roaming and unit call control negotiated with the
 *  FNE, one voice channel, availability checks on, and own unit 1001 registered.
 * @param harness Harness.
 */
static void prepareUnitCall(P25HostHarness& harness)
{
    prepareMobility(harness);
    harness.network()->activateUnitCallForTest();
    harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(1U));
    HostTestHooks::p25ConfigureU2U(*harness.m_control, true);
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
    drainTSBKs(*harness.m_control);
}

/**
 * @brief Registers a roaming SU of System ID sysId through a successful home answer and returns its WUID.
 * @param harness Harness prepared by prepareUnitCall().
 * @param sysId SUID System ID (WACN ID $BB800).
 * @param unitId SUID Unit ID.
 * @param profile Unit service profile the home returns, or nullptr for the legacy answer.
 * @returns uint32_t Assigned WUID.
 */
static uint32_t registerRoamerOf(P25HostHarness& harness, uint32_t sysId, uint32_t unitId,
    const network::roaming::UnitProfile* profile = nullptr)
{
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    buildUnitRegRequest(0xBB800U, sysId, unitId, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    drainTSBKs(*harness.m_control);

    const network::roaming::RoamingMessage reg = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_REG);
    network::roaming::RoamingMessage rsp;
    rsp.subFunc = network::NET_SUBFUNC::ROAM_SERVING_REG_RSP;
    rsp.txnId = reg.txnId;
    rsp.suid = reg.suid;
    rsp.result = network::roaming::RoamResult::SUCCESS;
    rsp.expires = network::roaming::ROAM_DEFAULT_EXPIRES;
    rsp.access = network::roaming::RoamAccess::FULL;
    if (profile != nullptr) {
        rsp.hasUnitProfile = true;
        rsp.unitProfile = *profile;
    }
    injectRoaming(harness, rsp);

    std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
    const std::vector<uint8_t>* ack = findTSBK(tsbks, p25::defines::TSBKO::IOSP_U_REG);
    REQUIRE(ack != nullptr);
    REQUIRE((((*ack)[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::ACCEPT);
    return getUint24(ack->data(), 7U);
}

/**
 * @brief Decodes every captured call control write of a sub-function.
 * @param harness Harness.
 * @param subFunc ROAMING sub-function.
 * @returns std::vector<network::roaming::CallMessage> Decoded messages, in write order.
 */
static std::vector<network::roaming::CallMessage> callWrites(P25HostHarness& harness, uint8_t subFunc)
{
    std::vector<network::roaming::CallMessage> msgs;
    for (const auto& write : harness.network()->roamingWrites()) {
        if (write.subFunc != subFunc) {
            continue;
        }

        network::roaming::CallMessage msg;
        REQUIRE(network::roaming::P25RoamingCall::decode(subFunc, write.data.data(), (uint32_t)write.data.size(), msg) ==
            network::roaming::RoamDecode::OK);
        msgs.push_back(msg);
    }

    return msgs;
}

/**
 * @brief Decodes the last captured call control write of a sub-function (REQUIREs one exists).
 * @param harness Harness.
 * @param subFunc ROAMING sub-function.
 * @returns network::roaming::CallMessage Decoded message.
 */
static network::roaming::CallMessage lastCallWrite(P25HostHarness& harness, uint8_t subFunc)
{
    const std::vector<network::roaming::CallMessage> msgs = callWrites(harness, subFunc);
    REQUIRE_FALSE(msgs.empty());
    return msgs.back();
}

/**
 * @brief Delivers a call control message to the host as if received from its FNE.
 * @param harness Harness.
 * @param msg Message.
 */
static void injectCall(P25HostHarness& harness, const network::roaming::CallMessage& msg)
{
    uint8_t buffer[network::roaming::MSG_ROAM_CALL_MAX_LEN];
    const uint32_t length = network::roaming::P25RoamingCall::encode(msg, buffer, sizeof(buffer));
    REQUIRE(length > 0U);
    harness.network()->injectRoamingForTest(msg.subFunc, std::vector<uint8_t>(buffer, buffer + length));
}

/**
 * @brief Builds a message on the same call segment as another.
 * @param msg Message naming the call.
 * @param subFunc ROAMING sub-function of the new message.
 * @returns network::roaming::CallMessage Message with the segment, call ID, origin and parties copied.
 */
static network::roaming::CallMessage onSegment(const network::roaming::CallMessage& msg, uint8_t subFunc)
{
    network::roaming::CallMessage out;
    out.subFunc = subFunc;
    out.segmentId = msg.segmentId;
    out.callId = msg.callId;
    out.origin = msg.origin;
    out.calling = msg.calling;
    out.called = msg.called;
    return out;
}

/**
 * @brief Builds the CALL_SETUP an FNE sends a host for its called serving role.
 * @param calling Calling SU.
 * @param called Called SU.
 * @param direct Flag indicating a direct call (no availability check).
 * @param callId Call ID.
 * @returns network::roaming::CallMessage Setup message.
 */
static network::roaming::CallMessage calledServingSetup(const network::roaming::SUID& calling, const network::roaming::SUID& called,
    bool direct, uint32_t callId = 0x00000055U)
{
    network::roaming::CallMessage msg;
    msg.subFunc = network::NET_SUBFUNC::ROAM_CALL_SETUP;
    msg.segmentId = 0x00001234U + callId;
    msg.callId = callId;
    msg.origin = network::roaming::RfssIdentity{ 0xBB800U, 0x003U, 0x02U };
    msg.calling = calling;
    msg.called = called;
    msg.targetRole = network::roaming::CallRole::CALLED_SERVING;
    msg.flags = direct ? network::roaming::ROAM_CALL_FLAG_DIRECT : 0U;
    msg.initialTx = network::roaming::CallInitialTx::CALLING;
    return msg;
}

TEST_CASE("P25 control channel host runs the calling serving end of unit call control", "[p25][host][roaming][u2u][unitcall]")
{
    using namespace p25::defines;
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareUnitCall(harness);
    CHECK(harness.network()->offersUnitCall());

    // site $BB800.$001 with own unit 1001; roamers of two different home systems
    const uint32_t roamerA = registerRoamerOf(harness, 0x002U, 1002U);
    const uint32_t roamerB = registerRoamerOf(harness, 0x003U, 1005U);
    REQUIRE(roamerA == 9000000U);
    REQUIRE(roamerB == 9000001U);
    const SUID own = { 0xBB800U, 0x001U, 1001U };
    const SUID suidA = { 0xBB800U, 0x002U, 1002U };
    const RfssIdentity site = { 0xBB800U, 0x001U, 0x01U };

    const uint32_t tsduBefore = harness.network()->tsduWriteCount();
    uint8_t raw[P25_TSBK_LENGTH_BYTES];

    // a request is acknowledged on air and set up with the FNE; no availability check, grant request or network
    //  copy leaves this site
    const auto requestAndCheck = [&](uint32_t srcId, uint32_t dstId, const SUID& calling, const SUID& called, bool extended) {
        if (extended) {
            REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control,
                buildExtendedUnitRequest(TSBKO::IOSP_UU_VCH, srcId, called.netId, called.sysId, called.unitId)));
        }
        else {
            buildUUVchRequest(srcId, dstId, raw);
            HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        }

        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* ack = findTSBK(tsbks, TSBKO::IOSP_ACK_RSP);
        REQUIRE(ack != nullptr);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_UU_ANS) == nullptr);
        CHECK(findTSBK(tsbks, TSBKO::OSP_DENY_RSP) == nullptr);
        CHECK(harness.network()->tsduWriteCount() == tsduBefore);

        const CallMessage setup = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP);
        CHECK(setup.targetRole == CallRole::CALLING_SERVING);
        CHECK(setup.origin == site);
        CHECK(setup.calling == calling);
        CHECK(setup.called == called);
        CHECK(setup.callId != 0U);
        CHECK(setup.segmentId != 0U);
        CHECK((setup.flags & ROAM_CALL_FLAG_DIRECT) == 0U);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);
        return setup;
    };

    SECTION("Roamer_Calls_An_Own_Unit") {
        requestAndCheck(roamerA, 1001U, suidA, own, false);
    }

    SECTION("Own_Unit_Calls_A_Roamer_By_Its_WUID") {
        requestAndCheck(1001U, roamerA, own, suidA, false);
    }

    SECTION("Own_Unit_Calls_A_Foreign_Unit_Elsewhere") {
        requestAndCheck(1001U, 0U, own, SUID{ 0xBB800U, 0x004U, 2000U }, true);
    }

    SECTION("Emergency_And_Protected_Requests_Carry_Their_Flags") {
        buildUUVchRequest(roamerA, 1001U, raw);
        raw[2U] = 0xC3U;                                                            // emergency, protected, priority 3
        edac::CRC::addCCITT162(raw, P25_TSBK_LENGTH_BYTES);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const CallMessage setup = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP);
        CHECK((setup.flags & ROAM_CALL_FLAG_EMERGENCY) != 0U);
        CHECK((setup.flags & ROAM_CALL_FLAG_PROTECTED) != 0U);
        CHECK((setup.flags & ROAM_CALL_FLAG_FULL_DUPLEX) == 0U);
        CHECK(setup.priority == 3U);
    }

    SECTION("Ringing_And_No_RF_Progress_Are_Queued_On_Air") {
        const CallMessage setup = requestAndCheck(roamerA, 1001U, suidA, own, false);

        // QUE_RSP: octet 3 reason, octets 7-9 target address
        CallMessage progress = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_PROGRESS);
        progress.progress = CallProgress::RINGING;
        injectCall(harness, progress);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* que = findTSBK(tsbks, TSBKO::OSP_QUE_RSP);
        REQUIRE(que != nullptr);
        CHECK((*que)[3U] == ReasonCode::QUE_TGT_UNIT_QUEUED);
        CHECK(getUint24(que->data(), 7U) == roamerA);

        progress.progress = CallProgress::NO_RF_AT_CALLED_SERV;
        injectCall(harness, progress);
        tsbks = drainTSBKs(*harness.m_control);
        que = findTSBK(tsbks, TSBKO::OSP_QUE_RSP);
        REQUIRE(que != nullptr);
        CHECK((*que)[3U] == ReasonCode::QUE_CHN_RESOURCE_NOT_AVAIL);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);
    }

    SECTION("Each_Failure_Is_Denied_With_Its_Mapped_Reason") {
        struct Mapping {
            uint8_t result;
            uint8_t reason;
        };
        const Mapping table[] = {
            { CallResult::VCE_NO_RTP, ReasonCode::DENY_NO_NET_RSRC_AVAIL },
            { CallResult::VCE_NO_RF, ReasonCode::DENY_NO_RF_RSRC_AVAIL },
            { CallResult::VCE_VOCODER_MODES_UNACCEPTED, ReasonCode::DENY_SYS_UNSUPPORTED_SVC },
            { CallResult::VCE_CALLING_SU_INHIBITED, ReasonCode::DENY_REQ_UNIT_NOT_AUTH },
            { CallResult::VCE_CALLING_SU_NOT_REG, ReasonCode::DENY_REQ_UNIT_NOT_REG_HOME },
            { CallResult::VCE_CALLED_SU_NOT_REG, ReasonCode::DENY_TGT_UNIT_NOT_REG_HOME },
            { CallResult::VCE_CALLING_SU_NOT_AUTHOR, ReasonCode::DENY_REQ_UNIT_NOT_AUTH },
            { CallResult::VCE_CALLED_SU_NOT_AUTHOR, ReasonCode::DENY_TGT_UNIT_NOT_AUTH },
            { CallResult::GEN_PROC_UNSUPPORTED, ReasonCode::DENY_SYS_UNSUPPORTED_SVC },
            { CallResult::VCE_CALLED_SU_INHIBITED, ReasonCode::DENY_TGT_UNIT_NOT_AUTH },
            { CallResult::VCE_CALLING_SU_UNKNOWN, ReasonCode::DENY_REQ_UNIT_NOT_VALID },
            { CallResult::VCE_CALLED_SU_UNKNOWN, ReasonCode::DENY_TGT_UNIT_NOT_VALID },
            { CallResult::VCE_CALLED_HOME_UNKNOWN, ReasonCode::DENY_TGT_HOME_UNKNOWN },
            { CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV, ReasonCode::DENY_TGT_UNIT_UNAVAILABLE },
            { CallResult::VCE_COLLIDING_CALL, ReasonCode::DENY_SVC_IN_USE },
            { CallResult::VCE_CALLED_SU_BUSY, ReasonCode::DENY_TGT_UNIT_UNAVAILABLE },
            { CallResult::VCE_CALLED_SU_REFUSE_CALL, ReasonCode::DENY_TGT_UNIT_REFUSED },
            { CallResult::VCE_CANNOT_PROTECT_AUDIO, ReasonCode::DENY_PROTECT_OPTION_NOT_VALID },
            { CallResult::VCE_CANNOT_UNPROTECT_AUDIO, ReasonCode::DENY_PROTECT_OPTION_NOT_VALID }
        };

        for (const Mapping& mapping : table) {
            INFO("result $" << std::hex << (uint32_t)mapping.result);
            const CallMessage setup = requestAndCheck(roamerA, 1001U, suidA, own, false);
            CallMessage result = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RESULT);
            result.result = mapping.result;
            injectCall(harness, result);

            // DENY_RSP: octet 3 reason, no additional information, octets 7-9 target address
            const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
            const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
            REQUIRE(deny != nullptr);
            CHECK((*deny)[3U] == mapping.reason);
            CHECK(((*deny)[2U] & 0x80U) == 0U);
            CHECK(getUint24(deny->data(), 4U) == 0U);
            CHECK(getUint24(deny->data(), 7U) == roamerA);
            CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);

            // a calling SU that is not held is asked to register again
            const bool reRegister = mapping.result == CallResult::VCE_CALLING_SU_NOT_REG || mapping.result == CallResult::VCE_CALLING_SU_UNKNOWN;
            CHECK((findTSBK(tsbks, TSBKO::OSP_U_REG_CMD) != nullptr) == reRegister);
        }

        // a failed setup ends at the FNE; nothing is released
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
    }

    SECTION("Success_Grants_Only_Once_RF_Is_Held_And_Then_Confirms") {
        const CallMessage setup = requestAndCheck(roamerA, 1001U, suidA, own, false);

        // the only voice channel is busy with a group call
        REQUIRE(HostTestHooks::p25SeedGrant(*harness.m_control, 1003U, 2001U, false));

        CallMessage result = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        result.result = CallResult::SUCCESS;
        result.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        result.initialTx = CallInitialTx::CALLING;
        injectCall(harness, result);

        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* que = findTSBK(tsbks, TSBKO::OSP_QUE_RSP);
        REQUIRE(que != nullptr);
        CHECK((*que)[3U] == ReasonCode::QUE_CHN_RESOURCE_NOT_AVAIL);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_UU_VCH) == nullptr);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_CONFIRM).empty());

        // the channel frees: the grant is aired with the calling unit as source (first to talk) and confirmed
        REQUIRE(HostTestHooks::p25ReleaseGrant(*harness.m_control, 2001U));
        HostTestHooks::p25ClockU2U(*harness.m_control, 10U);
        tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* grant = findTSBK(tsbks, TSBKO::IOSP_UU_VCH);
        REQUIRE(grant != nullptr);
        CHECK(getUint24(grant->data(), 4U) == 1001U);
        CHECK(getUint24(grant->data(), 7U) == roamerA);
        CHECK(HostTestHooks::p25IsU2UGranted(*harness.m_control, roamerA, 1001U));

        const CallMessage confirm = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_CONFIRM);
        CHECK(confirm.segmentId == setup.segmentId);
        CHECK(confirm.callId == setup.callId);
        CHECK((confirm.flags & ROAM_CALL_FLAG_RF_AVAILABLE) != 0U);
        CHECK(harness.network()->tsduWriteCount() == tsduBefore);

        // a request from either party during the call reuses the channel without another setup
        buildUUVchRequest(1001U, roamerA, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        tsbks = drainTSBKs(*harness.m_control);
        grant = findTSBK(tsbks, TSBKO::IOSP_UU_VCH);
        REQUIRE(grant != nullptr);
        CHECK(getUint24(grant->data(), 7U) == 1001U);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP).size() == 1U);

        // the call ends with its voice channel (the release callback runs before the grant is removed)
        HostTestHooks::p25UnitCallGrantReleased(*harness.m_control, 1001U);
        REQUIRE(HostTestHooks::p25ReleaseU2UGrant(*harness.m_control, 1001U));
        const CallMessage release = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        CHECK(release.direction == CallReleaseDir::TOWARD_CALLED);
        CHECK(release.reason == CallReleaseReason::NORMAL);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Success_With_The_Called_Unit_Talking_First_Reverses_The_Grant") {
        const CallMessage setup = requestAndCheck(roamerA, 1001U, suidA, own, false);
        CallMessage result = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        result.result = CallResult::SUCCESS;
        result.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        result.initialTx = CallInitialTx::CALLED;
        injectCall(harness, result);

        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* grant = findTSBK(tsbks, TSBKO::IOSP_UU_VCH);
        REQUIRE(grant != nullptr);
        CHECK(getUint24(grant->data(), 4U) == roamerA);
        CHECK(getUint24(grant->data(), 7U) == 1001U);
    }

    SECTION("Local_Voice_Channel_Wait_Times_Out_With_A_Release") {
        const CallMessage setup = requestAndCheck(roamerA, 1001U, suidA, own, false);
        REQUIRE(HostTestHooks::p25SeedGrant(*harness.m_control, 1003U, 2001U, false));
        CallMessage result = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        result.result = CallResult::SUCCESS;
        result.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        result.initialTx = CallInitialTx::CALLING;
        injectCall(harness, result);
        drainTSBKs(*harness.m_control);

        for (uint32_t i = 0U; i < 11U; i++) {
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        }

        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
        REQUIRE(deny != nullptr);
        CHECK((*deny)[3U] == ReasonCode::DENY_NO_RF_RSRC_AVAIL);
        const CallMessage release = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        CHECK(release.direction == CallReleaseDir::TOWARD_CALLED);
        CHECK(release.reason == CallReleaseReason::CANCEL);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Radio_Cancel_Releases_The_Setup") {
        const CallMessage setup = requestAndCheck(roamerA, 1001U, suidA, own, false);
        buildCancelServiceRequest(roamerA, TSBKO::IOSP_UU_VCH, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);

        const CallMessage release = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        CHECK(release.segmentId == setup.segmentId);
        CHECK(release.direction == CallReleaseDir::TOWARD_CALLED);
        CHECK(release.reason == CallReleaseReason::CANCEL);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Setup_Timeout_Denies_And_Releases") {
        requestAndCheck(roamerA, 1001U, suidA, own, false);
        for (uint32_t i = 0U; i < 33U; i++) {
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        }

        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
        REQUIRE(deny != nullptr);
        CHECK((*deny)[3U] == ReasonCode::DENY_CALL_TIMEOUT);
        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::CANCEL);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Network_Release_During_Setup_Denies_The_Caller") {
        const CallMessage setup = requestAndCheck(roamerA, 1001U, suidA, own, false);
        CallMessage release = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        release.direction = CallReleaseDir::TOWARD_CALLING;
        release.reason = CallReleaseReason::NO_RESPONSE;
        injectCall(harness, release);

        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
        REQUIRE(deny != nullptr);
        CHECK((*deny)[3U] == ReasonCode::DENY_CALL_TIMEOUT);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("A_Message_For_Another_Call_Is_Ignored") {
        const CallMessage setup = requestAndCheck(roamerA, 1001U, suidA, own, false);
        CallMessage result = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        result.callId = setup.callId + 1U;
        result.result = CallResult::VCE_CALLED_SU_BUSY;
        injectCall(harness, result);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::OSP_DENY_RSP) == nullptr);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);
    }

    SECTION("Prefer_Direct_From_The_Roamer_Profile") {
        UnitProfile profile;
        profile.unitCall = RoamUnitCall::BOTH;
        profile.prefSetup = RoamPrefSetup::DIRECT;
        profile.priority = 7U;
        const uint32_t roamerC = registerRoamerOf(harness, 0x002U, 1007U, &profile);
        buildUUVchRequest(roamerC, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const CallMessage setup = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP);
        CHECK((setup.flags & ROAM_CALL_FLAG_DIRECT) != 0U);
        CHECK(setup.priority == 7U);
    }

    SECTION("Own_Units_Keep_The_Local_Path") {
        REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1003U) == 1003U);
        drainTSBKs(*harness.m_control);
        buildUUVchRequest(1001U, 1003U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);

        uint8_t rsp[P25_TSBK_LENGTH_BYTES];
        bool pduSeen = false;
        REQUIRE(drainForTSBK(*harness.m_control, TSBKO::IOSP_UU_ANS, rsp, pduSeen));
        CHECK(getUint24(rsp, 4U) == 1003U);
        CHECK(getUint24(rsp, 7U) == 1001U);
        CHECK(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 1U);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP).empty());
    }
}

TEST_CASE("P25 unit call control fails closed at the calling serving host", "[p25][host][roaming][u2u][unitcall]")
{
    using namespace p25::defines;
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    uint8_t raw[P25_TSBK_LENGTH_BYTES];

    SECTION("Unit_Call_Control_Not_Negotiated") {
        prepareMobility(harness);
        harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
        REQUIRE(harness.m_chLookup.initializeRFCh(1U));
        REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
        const uint32_t wuid = registerRoamerOf(harness, 0x002U, 1002U);
        const uint32_t tsduBefore = harness.network()->tsduWriteCount();

        buildUUVchRequest(1001U, wuid, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
        REQUIRE(deny != nullptr);
        CHECK((*deny)[3U] == ReasonCode::DENY_SYS_UNSUPPORTED_SVC);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP).empty());
        CHECK(harness.network()->tsduWriteCount() == tsduBefore);
    }

    SECTION("Unverified_Roamer_Denied_Locally") {
        // a roamer admitted without its home (no link at registration time) has no unit-to-unit service
        harness.network()->activateForTest();
        prepareRoaming(harness, true, {}, 9000010U, true);
        harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
        REQUIRE(harness.m_chLookup.initializeRFCh(1U));
        REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
        const uint32_t wuid = registerUnit(harness, 0xBB800U, 0x002U, 1002U);
        REQUIRE(wuid == 9000000U);
        drainTSBKs(*harness.m_control);

        harness.network()->activateRoamingForTest(0xBB800U, 0x001U);
        harness.network()->activateUnitCallForTest();
        buildUUVchRequest(wuid, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
        REQUIRE(deny != nullptr);
        CHECK((*deny)[3U] == ReasonCode::DENY_REQ_UNIT_NOT_REG_HOME);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP).empty());
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Rejected_Setup_Is_Denied_As_Unsupported") {
        prepareUnitCall(harness);
        const uint32_t wuid = registerRoamerOf(harness, 0x002U, 1002U);
        buildUUVchRequest(wuid, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        drainTSBKs(*harness.m_control);
        const CallMessage setup = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP);

        RoamingMessage gen;
        gen.subFunc = network::NET_SUBFUNC::ROAM_GEN_RSP;
        gen.txnId = setup.segmentId;
        gen.rejectedSubFunc = network::NET_SUBFUNC::ROAM_CALL_SETUP;
        gen.result = RoamResult::GEN_PROC_UNSUPPORTED;
        injectRoaming(harness, gen);

        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
        REQUIRE(deny != nullptr);
        CHECK((*deny)[3U] == ReasonCode::DENY_SYS_UNSUPPORTED_SVC);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Network_Grant_Or_Answer_Naming_A_Roaming_Unit_Is_Not_Aired") {
        prepareUnitCall(harness);
        uint8_t rsp[P25_TSBK_LENGTH_BYTES];
        bool pduSeen = false;

        // a grant between a foreign unit and an own unit
        ::memset(raw, 0x00U, sizeof(raw));
        raw[0U] = 0x80U | TSBKO::IOSP_UU_VCH;
        raw[1U] = MFG_STANDARD;
        SET_UINT24(1001U, raw, 4U);
        SET_UINT24(4000U, raw, 7U);
        edac::CRC::addCCITT162(raw, P25_TSBK_LENGTH_BYTES);
        harness.network()->queueTSDU(networkUnitLC(4000U, 1001U, 0xBB800U, 0x003U), raw, network::NET_CTRL_SRC_SUID);
        HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        CHECK_FALSE(drainForTSBK(*harness.m_control, TSBKO::IOSP_UU_VCH, rsp, pduSeen));
        CHECK_FALSE(pduSeen);

        // an answer request from a foreign unit
        buildUUAnswerRequest(3000U, 1001U, raw);
        harness.network()->queueTSDU(networkUnitLC(3000U, 1001U, 0xBB800U, 0x003U), raw, network::NET_CTRL_SRC_SUID);
        HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        CHECK_FALSE(drainForTSBK(*harness.m_control, TSBKO::IOSP_UU_ANS, rsp, pduSeen));
        CHECK_FALSE(pduSeen);
        CHECK(HostTestHooks::p25PendingU2UCount(*harness.m_control) == 0U);
    }
}

TEST_CASE("P25 control channel host runs the called serving end of unit call control", "[p25][host][roaming][u2u][unitcall]")
{
    using namespace p25::defines;
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareUnitCall(harness);
    const uint32_t roamerA = registerRoamerOf(harness, 0x002U, 1002U);
    REQUIRE(roamerA == 9000000U);

    const SUID own = { 0xBB800U, 0x001U, 1001U };
    const SUID far = { 0xBB800U, 0x003U, 3000U };
    const uint32_t tsduBefore = harness.network()->tsduWriteCount();
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    p25::data::DataHeader header;
    uint8_t userData[P25_MAX_PDU_BLOCKS * P25_PDU_CONFIRMED_LENGTH_BYTES + 2U];
    ::memset(userData, 0x00U, sizeof(userData));

    // drains the last PDU; a PDU written within the native-modem guard of the last one would wait for the guard
    const auto drainPDU = [&]() {
        const bool found = drainForPDU(*harness.m_control, header, userData);
        HostTestHooks::p25SetRFPDUPacing(*harness.m_control, 0U);
        return found;
    };

    // a unit of another system with no address here calls own unit 1001 with an availability check
    const auto setupWithCheck = [&]() {
        const CallMessage setup = calledServingSetup(far, own, false);
        injectCall(harness, setup);

        // the caller has no address here: the extended answer request names it by its identity
        REQUIRE(drainPDU());
        CHECK(header.getAMBTOpcode() == TSBKO::IOSP_UU_ANS);
        CHECK(header.getLLId() == 1001U);
        CHECK(userData[1U] == 0xBBU);                                               // calling WACN ID $BB800
        CHECK(userData[2U] == 0x80U);
        CHECK(userData[3U] == 0x00U);                                               // calling System ID $003
        CHECK(userData[4U] == 0x03U);
        CHECK(getUint24(userData, 5U) == 3000U);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).empty());
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);
        return setup;
    };

    const auto answer = [&](uint8_t response) {
        buildUUAnswerResponse(1001U, 0U, response, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
    };

    SECTION("Called_Unit_Not_Registered_Here") {
        const CallMessage setup = calledServingSetup(far, SUID{ 0xBB800U, 0x001U, 1009U }, false);
        injectCall(harness, setup);
        const CallMessage result = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(result.segmentId == setup.segmentId);
        CHECK(result.callId == setup.callId);
        CHECK(result.origin == setup.origin);
        CHECK(result.result == CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Setup_For_Another_Role_Is_Unsupported") {
        CallMessage setup = calledServingSetup(far, own, false);
        setup.targetRole = CallRole::CALLED_HOME;
        injectCall(harness, setup);
        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::GEN_PROC_UNSUPPORTED);
    }

    SECTION("Proceed_Answers_Success_And_The_Confirm_Grants") {
        const CallMessage setup = setupWithCheck();
        answer(ResponseCode::ANS_PROCEED);

        // success only with a channel held; nothing is granted on air before the confirm
        const CallMessage result = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(result.result == CallResult::SUCCESS);
        CHECK((result.flags & ROAM_CALL_FLAG_RF_AVAILABLE) != 0U);
        CHECK(result.initialTx == CallInitialTx::CALLING);
        CHECK_FALSE(drainPDU());

        CallMessage confirm = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_CONFIRM);
        confirm.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        injectCall(harness, confirm);

        // the extended grant names the caller by its identity with source address 0; it talks first
        REQUIRE(drainPDU());
        CHECK(header.getAMBTOpcode() == TSBKO::IOSP_UU_VCH);
        CHECK(header.getLLId() == 0U);
        CHECK(userData[0U] == 0xBBU);                                               // source WACN ID $BB800
        CHECK(userData[1U] == 0x80U);
        CHECK(userData[2U] == 0x00U);                                               // source System ID $003
        CHECK(userData[3U] == 0x03U);
        CHECK(getUint24(userData, 4U) == 3000U);                                    // source ID
        CHECK(getUint24(userData, 7U) == 1001U);                                    // target address
        CHECK(HostTestHooks::p25IsU2UGranted(*harness.m_control, 0U, 1001U));
        CHECK(harness.network()->tsduWriteCount() == tsduBefore);

        // a network release ends the call on air without a release back
        CallMessage release = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        release.direction = CallReleaseDir::TOWARD_CALLED;
        injectCall(harness, release);
        CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, 0U, 1001U));
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
    }

    SECTION("Deny_Answers_Refused") {
        setupWithCheck();
        answer(ResponseCode::ANS_DENY);
        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::VCE_CALLED_SU_REFUSE_CALL);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Cancel_While_Ringing_Answers_Refused") {
        // the called unit refuses by cancelling while alerted: the setup is answered refused, never released normally
        setupWithCheck();
        answer(ResponseCode::ANS_WAIT);
        p25::UnitCallControl* unitCall = HostTestHooks::p25UnitCall(*harness.m_control);
        REQUIRE(unitCall->processCancel(1001U));
        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::VCE_CALLED_SU_REFUSE_CALL);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Wait_Rings_Then_Proceed") {
        setupWithCheck();
        answer(ResponseCode::ANS_WAIT);
        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_PROGRESS).progress == CallProgress::RINGING);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).empty());

        answer(ResponseCode::ANS_PROCEED);
        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::SUCCESS);
    }

    SECTION("No_Answer_Is_Busy") {
        setupWithCheck();
        for (uint32_t i = 0U; i < 16U; i++) {
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        }

        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::VCE_CALLED_SU_BUSY);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Called_Unit_In_Another_Call_Is_Busy") {
        injectCall(harness, calledServingSetup(far, own, true));
        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::SUCCESS);

        const CallMessage second = calledServingSetup(SUID{ 0xBB800U, 0x003U, 3001U }, own, true, 0x00000056U);
        injectCall(harness, second);
        const CallMessage result = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(result.callId == second.callId);
        CHECK(result.result == CallResult::VCE_CALLED_SU_BUSY);
    }

    SECTION("Direct_Call_Skips_The_Availability_Check") {
        injectCall(harness, calledServingSetup(far, own, true));
        CHECK_FALSE(drainPDU());
        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::SUCCESS);
    }

    SECTION("No_RF_Then_RF") {
        REQUIRE(HostTestHooks::p25SeedGrant(*harness.m_control, 1003U, 2001U, false));
        injectCall(harness, calledServingSetup(far, own, true));
        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_PROGRESS).progress == CallProgress::NO_RF_AT_CALLED_SERV);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).empty());

        REQUIRE(HostTestHooks::p25ReleaseGrant(*harness.m_control, 2001U));
        HostTestHooks::p25ClockU2U(*harness.m_control, 10U);
        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::SUCCESS);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_PROGRESS).size() == 1U);
    }

    SECTION("No_RF_Within_The_Local_Timer") {
        REQUIRE(HostTestHooks::p25SeedGrant(*harness.m_control, 1003U, 2001U, false));
        injectCall(harness, calledServingSetup(far, own, true));
        for (uint32_t i = 0U; i < 11U; i++) {
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        }

        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::VCE_NO_RF);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Called_Unit_Cancels_While_Queued_For_A_Voice_Channel") {
        // the called unit proceeded but no voice channel is free, so the call waits for one: its cancel answers the
        //  setup refused, the call is not released as an established one, and nothing is left to grant later
        REQUIRE(HostTestHooks::p25SeedGrant(*harness.m_control, 1003U, 2001U, false));
        setupWithCheck();
        answer(ResponseCode::ANS_PROCEED);
        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_PROGRESS).progress == CallProgress::NO_RF_AT_CALLED_SERV);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).empty());
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);
        drainTSBKs(*harness.m_control);

        buildCancelServiceRequest(1001U, TSBKO::IOSP_UU_VCH, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);

        // the cause sent is the called unit's refusal, once, and no release follows
        const std::vector<CallMessage> results = callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        REQUIRE(results.size() == 1U);
        CHECK(results[0U].result == CallResult::VCE_CALLED_SU_REFUSE_CALL);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
        CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, 0U, 1001U));

        // the cancelling radio hears its cancel acknowledged and no grant or answer request
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_ACK_RSP) != nullptr);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_UU_VCH) == nullptr);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_UU_ANS) == nullptr);

        // a voice channel freeing afterward finds no call to grant: nothing is granted, aired or sent
        REQUIRE(HostTestHooks::p25ReleaseGrant(*harness.m_control, 2001U));
        for (uint32_t i = 0U; i < 12U; i++) {
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        }

        CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, 0U, 1001U));
        CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, 1001U));

        // the only result sent is the refusal, the same bytes again while the FNE has not confirmed it
        const std::vector<CallMessage> copies = callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        REQUIRE_FALSE(copies.empty());
        for (const CallMessage& copy : copies) {
            CHECK(copy.result == CallResult::VCE_CALLED_SU_REFUSE_CALL);
            CHECK(copy.callId == results[0U].callId);
        }
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
        tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_UU_VCH) == nullptr);
    }

    SECTION("Release_Before_The_Grant_Frees_The_Channel") {
        const CallMessage setup = calledServingSetup(far, own, true);
        injectCall(harness, setup);
        REQUIRE(HostTestHooks::p25IsU2UGranted(*harness.m_control, 0U, 1001U));

        CallMessage release = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        release.direction = CallReleaseDir::TOWARD_CALLED;
        release.reason = CallReleaseReason::CANCEL;
        injectCall(harness, release);
        CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, 0U, 1001U));
        CHECK_FALSE(drainPDU());
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Roamer_Called_By_A_Unit_Of_Another_System") {
        // the roamer's own grant names it by its WUID, the caller by its identity with address 0
        const CallMessage setup = calledServingSetup(far, SUID{ 0xBB800U, 0x002U, 1002U }, true);
        injectCall(harness, setup);
        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::SUCCESS);

        CallMessage confirm = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_CONFIRM);
        confirm.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        injectCall(harness, confirm);
        REQUIRE(drainPDU());
        CHECK(header.getAMBTOpcode() == TSBKO::IOSP_UU_VCH);
        CHECK(getUint24(userData, 7U) == roamerA);                                  // target address
        CHECK(HostTestHooks::p25IsU2UGranted(*harness.m_control, 0U, roamerA));

        // the voice channel releasing ends the call toward the calling side
        HostTestHooks::p25UnitCallGrantReleased(*harness.m_control, roamerA);
        REQUIRE(HostTestHooks::p25ReleaseU2UGrant(*harness.m_control, roamerA));
        const CallMessage release = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        CHECK(release.direction == CallReleaseDir::TOWARD_CALLING);
        CHECK(release.reason == CallReleaseReason::NORMAL);
    }
}

/**
 * @brief Builds the in-call roaming CALL_SETUP a home sends toward the new serving host of a party.
 * @param calling Calling SU.
 * @param called Called SU.
 * @param role Target role (CALLED_SERVING for the called SU, CALLING_SERVING for the calling SU).
 * @param initialTx Initial transmitter the home chose (CallInitialTx::E).
 * @param callId Call ID.
 * @returns network::roaming::CallMessage Setup message on an FNE-chosen segment, without the direct flag.
 */
static network::roaming::CallMessage inCallSetup(const network::roaming::SUID& calling, const network::roaming::SUID& called,
    network::roaming::CallRole::E role, uint8_t initialTx, uint32_t callId = 0x00000077U)
{
    network::roaming::CallMessage msg;
    msg.subFunc = network::NET_SUBFUNC::ROAM_CALL_SETUP;
    msg.segmentId = 0x00009000U + callId;
    msg.callId = callId;
    msg.origin = network::roaming::RfssIdentity{ 0xBB800U, 0x003U, 0x02U };
    msg.calling = calling;
    msg.called = called;
    msg.targetRole = role;
    msg.flags = network::roaming::ROAM_CALL_FLAG_IN_CALL_ROAMING;
    msg.initialTx = initialTx;
    return msg;
}

TEST_CASE("P25 control channel host takes in-call roaming segments of unit call control", "[p25][host][roaming][u2u][unitcall]")
{
    using namespace p25::defines;
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareUnitCall(harness);
    const uint32_t roamerA = registerRoamerOf(harness, 0x002U, 1002U);
    REQUIRE(roamerA == 9000000U);

    const SUID own = { 0xBB800U, 0x001U, 1001U };
    const SUID suidA = { 0xBB800U, 0x002U, 1002U };
    const SUID far = { 0xBB800U, 0x003U, 3000U };
    const uint32_t tsduBefore = harness.network()->tsduWriteCount();
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    p25::data::DataHeader header;
    uint8_t userData[P25_MAX_PDU_BLOCKS * P25_PDU_CONFIRMED_LENGTH_BYTES + 2U];
    ::memset(userData, 0x00U, sizeof(userData));

    // drains every queued RF frame: returns the decoded TSBKs and counts the PDU frames (an extended answer request
    //  or grant naming a unit with no address here is a PDU)
    const auto drainFrames = [&](size_t& pdus) {
        std::vector<std::vector<uint8_t>> tsbks;
        pdus = 0U;
        uint8_t frame[P25_PDU_FRAME_LENGTH_BYTES + 2U];
        uint32_t len = 0U;
        while ((len = harness.m_control->getFrame(frame)) > 0U) {
            if (frame[0U] == modem::TAG_EOT) {
                continue;
            }

            if (len != P25_TSDU_FRAME_LENGTH_BYTES + 2U) {
                pdus++;
                continue;
            }

            std::unique_ptr<p25::lc::TSBK> tsbk = p25::lc::tsbk::TSBKFactory::createTSBK(frame + 2U);
            if (tsbk != nullptr && tsbk->getDecodedRaw() != nullptr) {
                const uint8_t* bytes = tsbk->getDecodedRaw();
                tsbks.push_back(std::vector<uint8_t>(bytes, bytes + P25_TSBK_LENGTH_BYTES));
            }
        }

        HostTestHooks::p25SetRFPDUPacing(*harness.m_control, 0U);
        return tsbks;
    };

    // nothing is aired to either unit while the segment is set up: no answer request, queue, acknowledge, deny or grant
    const auto checkNothingAired = [&]() {
        size_t pdus = 0U;
        const std::vector<std::vector<uint8_t>> tsbks = drainFrames(pdus);
        CHECK(pdus == 0U);
        for (const uint8_t lco : { TSBKO::IOSP_UU_ANS, TSBKO::IOSP_UU_VCH, TSBKO::OSP_QUE_RSP, TSBKO::IOSP_ACK_RSP, TSBKO::OSP_DENY_RSP }) {
            INFO("lco $" << std::hex << (uint32_t)lco);
            CHECK(findTSBK(tsbks, lco) == nullptr);
        }
    };

    const auto drainPDU = [&]() {
        const bool found = drainForPDU(*harness.m_control, header, userData);
        HostTestHooks::p25SetRFPDUPacing(*harness.m_control, 0U);
        return found;
    };

    const auto confirmOn = [&](const CallMessage& setup) {
        CallMessage confirm = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_CONFIRM);
        confirm.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        injectCall(harness, confirm);
    };

    SECTION("Called_Serving_Answers_Without_A_Check_Or_Progress_And_Grants_The_Initial_Transmitter_On_Confirm") {
        // without the direct flag: an in-call roaming segment still runs no availability check
        const CallMessage setup = inCallSetup(far, own, CallRole::CALLED_SERVING, CallInitialTx::CALLED);
        injectCall(harness, setup);
        checkNothingAired();
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_PROGRESS).empty());

        const CallMessage result = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(result.segmentId == setup.segmentId);
        CHECK(result.callId == setup.callId);
        CHECK(result.origin == setup.origin);
        CHECK(result.result == CallResult::SUCCESS);
        CHECK((result.flags & ROAM_CALL_FLAG_RF_AVAILABLE) != 0U);
        CHECK(result.initialTx == CallInitialTx::CALLED);
        CHECK(HostTestHooks::p25IsU2UGranted(*harness.m_control, 0U, 1001U));

        // a repeated setup is answered again with the same result, and nothing else changes
        injectCall(harness, setup);
        const std::vector<CallMessage> results = callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        REQUIRE(results.size() == 2U);
        CHECK(results[1U].segmentId == results[0U].segmentId);
        CHECK(results[1U].result == CallResult::SUCCESS);
        checkNothingAired();

        // the confirm grants with the called unit, which the home chose to talk first, as source
        confirmOn(setup);
        REQUIRE(drainPDU());
        CHECK(header.getAMBTOpcode() == TSBKO::IOSP_UU_VCH);
        CHECK(header.getLLId() == 1001U);                                           // source address
        CHECK(getUint24(userData, 4U) == 1001U);                                    // source ID
        CHECK(getUint24(userData, 7U) == 0U);                                       // target address (none here)
        CHECK(getUint24(userData, 17U) == 3000U);                                   // target ID
        CHECK(harness.network()->tsduWriteCount() == tsduBefore);

        // afterwards it is the called side: a network release ends the call without a release back
        CallMessage release = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        release.direction = CallReleaseDir::TOWARD_CALLED;
        injectCall(harness, release);
        CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, 0U, 1001U));
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
    }

    SECTION("Calling_Serving_Answers_Instead_Of_Awaiting_A_Result_And_Grants_On_Confirm") {
        // the calling roamer moved here; the call was set up by another RFSS
        const CallMessage setup = inCallSetup(suidA, far, CallRole::CALLING_SERVING, CallInitialTx::CALLING);
        injectCall(harness, setup);
        checkNothingAired();
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_PROGRESS).empty());
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP).empty());

        const CallMessage result = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(result.segmentId == setup.segmentId);
        CHECK(result.origin == setup.origin);
        CHECK(result.result == CallResult::SUCCESS);
        CHECK((result.flags & ROAM_CALL_FLAG_RF_AVAILABLE) != 0U);
        CHECK(result.initialTx == CallInitialTx::CALLING);
        CHECK(HostTestHooks::p25IsU2UGranted(*harness.m_control, 0U, roamerA));

        // progress or a result on the FNE-chosen segment does not touch the record
        CallMessage stray = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        stray.result = CallResult::VCE_CALLED_SU_BUSY;
        injectCall(harness, stray);
        checkNothingAired();
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);

        // the confirm grants with the calling roamer, by its WUID and home identity, as source; no confirm is sent back
        confirmOn(setup);
        REQUIRE(drainPDU());
        CHECK(header.getAMBTOpcode() == TSBKO::IOSP_UU_VCH);
        CHECK(header.getLLId() == roamerA);                                         // source address
        CHECK(getUint24(userData, 4U) == 1002U);                                    // source ID (home Unit ID)
        CHECK(getUint24(userData, 17U) == 3000U);                                   // target ID
        const std::vector<CallMessage> confirms = callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_CONFIRM);
        REQUIRE(confirms.size() == 1U);                                             // only the stray failure's acknowledgement
        CHECK(confirms[0U].flags == 0U);

        // afterwards it is the calling side: the voice channel releasing ends the call toward the called side
        HostTestHooks::p25UnitCallGrantReleased(*harness.m_control, roamerA);
        REQUIRE(HostTestHooks::p25ReleaseU2UGrant(*harness.m_control, roamerA));
        const CallMessage release = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        CHECK(release.segmentId == setup.segmentId);
        CHECK(release.direction == CallReleaseDir::TOWARD_CALLED);
        CHECK(release.reason == CallReleaseReason::NORMAL);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Calling_Serving_Talker_Follows_The_Initial_Transmitter") {
        const CallMessage setup = inCallSetup(own, suidA, CallRole::CALLING_SERVING, CallInitialTx::CALLED);
        injectCall(harness, setup);
        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::SUCCESS);

        // both parties have an address here: the plain grant names the called roamer as source
        confirmOn(setup);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* grant = findTSBK(tsbks, TSBKO::IOSP_UU_VCH);
        REQUIRE(grant != nullptr);
        CHECK(getUint24(grant->data(), 4U) == 1001U);                               // target address
        CHECK(getUint24(grant->data(), 7U) == roamerA);                             // source address
    }

    SECTION("No_RF_Answers_VCE_NO_RF_After_The_Local_Timer_Without_Progress") {
        REQUIRE(HostTestHooks::p25SeedGrant(*harness.m_control, 1003U, 2001U, false));
        for (const CallRole::E role : { CallRole::CALLED_SERVING, CallRole::CALLING_SERVING }) {
            INFO("role " << (uint32_t)role);
            const bool calling = role == CallRole::CALLING_SERVING;
            const CallMessage setup = calling ? inCallSetup(suidA, far, role, CallInitialTx::CALLING) :
                inCallSetup(far, own, role, CallInitialTx::CALLING);
            const size_t resultsBefore = callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).size();
            injectCall(harness, setup);
            checkNothingAired();
            CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).size() == resultsBefore);

            for (uint32_t i = 0U; i < 11U; i++) {
                HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
            }

            checkNothingAired();
            const CallMessage result = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
            CHECK(result.segmentId == setup.segmentId);
            CHECK(result.result == CallResult::VCE_NO_RF);
            CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_PROGRESS).empty());
            CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
            CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
        }
    }

    SECTION("No_RF_Then_RF_Answers_Success") {
        REQUIRE(HostTestHooks::p25SeedGrant(*harness.m_control, 1003U, 2001U, false));
        injectCall(harness, inCallSetup(far, own, CallRole::CALLED_SERVING, CallInitialTx::CALLING));
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).empty());

        REQUIRE(HostTestHooks::p25ReleaseGrant(*harness.m_control, 2001U));
        HostTestHooks::p25ClockU2U(*harness.m_control, 10U);
        CHECK(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::SUCCESS);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_PROGRESS).empty());
    }

    SECTION("Party_Not_Registered_Here") {
        // an own unit not registered, and a roamer with no WUID here, in each role
        const CallMessage called = inCallSetup(far, SUID{ 0xBB800U, 0x001U, 1009U }, CallRole::CALLED_SERVING, CallInitialTx::CALLING);
        injectCall(harness, called);
        CallMessage result = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(result.segmentId == called.segmentId);
        CHECK(result.result == CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV);

        const CallMessage calling = inCallSetup(SUID{ 0xBB800U, 0x002U, 1003U }, far, CallRole::CALLING_SERVING, CallInitialTx::CALLING,
            0x00000078U);
        injectCall(harness, calling);
        result = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(result.segmentId == calling.segmentId);
        CHECK(result.result == CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV);

        checkNothingAired();
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Unit_In_Another_Call_Or_Grant_Is_Busy") {
        // the roamer talks on a group grant, which takes the only voice channel
        REQUIRE(HostTestHooks::p25SeedGrant(*harness.m_control, roamerA, 2001U, false));
        const CallMessage calling = inCallSetup(suidA, far, CallRole::CALLING_SERVING, CallInitialTx::CALLING, 0x00000079U);
        injectCall(harness, calling);
        CallMessage result = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(result.callId == calling.callId);
        CHECK(result.result == CallResult::VCE_CALLED_SU_BUSY);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);

        // own unit 1001 is the called party of another call, still waiting for a voice channel
        injectCall(harness, calledServingSetup(far, own, true));
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);

        const CallMessage moving = inCallSetup(SUID{ 0xBB800U, 0x003U, 3001U }, own, CallRole::CALLED_SERVING, CallInitialTx::CALLING);
        injectCall(harness, moving);
        result = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(result.callId == moving.callId);
        CHECK(result.result == CallResult::VCE_CALLED_SU_BUSY);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);
    }

    SECTION("A_Record_Of_The_Same_Call_Is_Not_Busy_Another_Call_Is") {
        // own unit 1001 calls roamer $BB800.$003.1005, not here yet; the call is established at this calling serving host
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedUnitRequest(TSBKO::IOSP_UU_VCH, 1001U, 0xBB800U, 0x003U, 1005U)));
        const CallMessage ownSetup = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP);
        CallMessage ok = onSegment(ownSetup, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        ok.result = CallResult::SUCCESS;
        ok.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        ok.initialTx = CallInitialTx::CALLING;
        injectCall(harness, ok);
        REQUIRE(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_CONFIRM).size() == 1U);
        drainTSBKs(*harness.m_control);

        // the called roamer registers here and its home moves the call: the record this host holds for the same call
        //  in the calling role does not make it or the calling unit busy
        registerRoamerOf(harness, 0x003U, 1005U);
        CallMessage same = inCallSetup(ownSetup.calling, ownSetup.called, CallRole::CALLED_SERVING, CallInitialTx::CALLING,
            ownSetup.callId);
        same.origin = ownSetup.origin;
        injectCall(harness, same);
        for (const CallMessage& result : callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT)) {
            CHECK(result.result != CallResult::VCE_CALLED_SU_BUSY);
        }
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 2U);

        // a setup for another call of the same parties is busy
        CallMessage other = inCallSetup(ownSetup.calling, ownSetup.called, CallRole::CALLED_SERVING, CallInitialTx::CALLING,
            ownSetup.callId + 1U);
        other.origin = ownSetup.origin;
        injectCall(harness, other);
        const CallMessage result = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(result.callId == other.callId);
        CHECK(result.result == CallResult::VCE_CALLED_SU_BUSY);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 2U);
    }

    SECTION("Release_Before_Confirm_Frees_The_Reservation_Silently") {
        for (const CallRole::E role : { CallRole::CALLED_SERVING, CallRole::CALLING_SERVING }) {
            INFO("role " << (uint32_t)role);
            const bool calling = role == CallRole::CALLING_SERVING;
            const CallMessage setup = calling ? inCallSetup(suidA, far, role, CallInitialTx::CALLING) :
                inCallSetup(far, own, role, CallInitialTx::CALLING);
            const uint32_t address = calling ? roamerA : 1001U;
            injectCall(harness, setup);
            REQUIRE(HostTestHooks::p25IsU2UGranted(*harness.m_control, 0U, address));

            // the home cancels the pending segment toward this host
            CallMessage release = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
            release.direction = calling ? CallReleaseDir::TOWARD_CALLING : CallReleaseDir::TOWARD_CALLED;
            release.reason = CallReleaseReason::CANCEL;
            injectCall(harness, release);
            CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, 0U, address));
            CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
            CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
            checkNothingAired();
        }
    }

    SECTION("Confirm_Timeout_Releases_Toward_The_Called_Side_From_The_Calling_Role") {
        const CallMessage setup = inCallSetup(suidA, far, CallRole::CALLING_SERVING, CallInitialTx::CALLING);
        injectCall(harness, setup);
        for (uint32_t i = 0U; i < 33U; i++) {
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        }

        const CallMessage release = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        CHECK(release.segmentId == setup.segmentId);
        CHECK(release.direction == CallReleaseDir::TOWARD_CALLED);
        CHECK(release.reason == CallReleaseReason::NO_RESPONSE);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
        checkNothingAired();
    }

    SECTION("Previous_Serving_Roamed_Release_Is_Unchanged") {
        // established called serving call: ends on air, nothing sent back
        const CallMessage called = calledServingSetup(far, own, true);
        injectCall(harness, called);
        confirmOn(called);
        REQUIRE(drainPDU());
        CallMessage release = onSegment(called, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        release.direction = CallReleaseDir::TOWARD_CALLED;
        release.reason = CallReleaseReason::ROAMED;
        injectCall(harness, release);
        CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, 0U, 1001U));
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);

        // calling serving setup: the calling unit is denied as target unavailable
        buildUUVchRequest(roamerA, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        drainTSBKs(*harness.m_control);
        const CallMessage setup = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP);
        release = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        release.direction = CallReleaseDir::TOWARD_CALLING;
        release.reason = CallReleaseReason::ROAMED;
        injectCall(harness, release);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
        REQUIRE(deny != nullptr);
        CHECK((*deny)[3U] == ReasonCode::DENY_TGT_UNIT_UNAVAILABLE);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
    }

    SECTION("A_Setup_Without_The_Flag_Behaves_As_Before") {
        // the same setup without the in-call roaming flag runs the availability check
        CallMessage setup = inCallSetup(far, own, CallRole::CALLED_SERVING, CallInitialTx::CALLING);
        setup.flags = 0U;
        injectCall(harness, setup);
        REQUIRE(drainPDU());
        CHECK(header.getAMBTOpcode() == TSBKO::IOSP_UU_ANS);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).empty());

        // and the calling serving role is not taken without it
        CallMessage calling = inCallSetup(suidA, far, CallRole::CALLING_SERVING, CallInitialTx::CALLING, 0x00000078U);
        calling.flags = 0U;
        injectCall(harness, calling);
        const CallMessage result = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(result.callId == calling.callId);
        CHECK(result.result == CallResult::GEN_PROC_UNSUPPORTED);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);
    }
}

TEST_CASE("P25 in-call roaming segments fail closed without unit call control", "[p25][host][roaming][u2u][unitcall]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareMobility(harness);
    harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(1U));
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
    drainTSBKs(*harness.m_control);

    const CallMessage setup = inCallSetup(SUID{ 0xBB800U, 0x003U, 3000U }, SUID{ 0xBB800U, 0x001U, 1001U }, CallRole::CALLED_SERVING,
        CallInitialTx::CALLING);
    injectCall(harness, setup);
    const CallMessage result = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
    CHECK(result.segmentId == setup.segmentId);
    CHECK(result.result == CallResult::GEN_PROC_UNSUPPORTED);
    CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*harness.m_control, 0U, 1001U));
}

/**
 * @brief Sets an unsigned field of a voice channel permit request.
 * @param[in,out] req Permit request.
 * @param key Field name.
 * @param value Field value.
 */
static void setPermitField(json::object& req, const char* key, uint32_t value)
{
    req[key].set<uint32_t>(value);
}

/**
 * @brief Builds a unit-to-unit voice channel permit request.
 * @param dstId Grant owner address.
 * @param srcId Source address.
 * @returns json::object Permit request.
 */
static json::object unitToUnitPermit(uint32_t dstId, uint32_t srcId)
{
    json::object req = json::object();
    setPermitField(req, "dstId", dstId);
    setPermitField(req, "srcId", srcId);
    bool unitToUnit = true;
    req["unitToUnit"].set<bool>(unitToUnit);
    return req;
}

TEST_CASE("P25 unit call control keeps its calls consistent while the RF thread and the main loop run at once",
    "[p25][host][roaming][u2u][unitcall][concurrency]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareUnitCall(harness);
    const uint32_t roamer = registerRoamerOf(harness, 0x002U, 1002U);
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1003U) == 1003U);
    drainTSBKs(*harness.m_control);

    p25::UnitParty caller;
    p25::UnitParty called;
    REQUIRE(HostTestHooks::p25AirUnitParty(*harness.m_control, roamer, caller));
    REQUIRE(HostTestHooks::p25AirUnitParty(*harness.m_control, 1001U, called));
    p25::UnitCallControl* unitCall = HostTestHooks::p25UnitCall(*harness.m_control);
    const SUID own = { 0xBB800U, 0x001U, 1003U };
    const SUID far = { 0xBB800U, 0x003U, 3000U };
    const size_t setupsBefore = callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP).size();
    const size_t releasesBefore = callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).size();
    const size_t resultsBefore = callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).size();
    const uint32_t ITERATIONS = 2000U;

    std::atomic<bool> start(false);

    // the modem RF thread: the roamer asks for a call with own unit 1001 and cancels it
    std::thread rf([&]() {
        while (!start.load()) {
            std::this_thread::yield();
        }

        for (uint32_t i = 0U; i < ITERATIONS; i++) {
            unitCall->processRequest(caller, called, 0x00U);
            unitCall->processCancel(roamer);
        }
    });

    // the main loop: the FNE sets up a direct call to own unit 1003 and releases it, and the clock runs
    start.store(true);
    for (uint32_t i = 0U; i < ITERATIONS; i++) {
        const CallMessage setup = calledServingSetup(far, own, true, 0x00010000U + i);
        injectCall(harness, setup);
        CallMessage release = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        release.direction = CallReleaseDir::TOWARD_CALLED;
        release.reason = CallReleaseReason::NORMAL;
        injectCall(harness, release);
        unitCall->clock(1U);
        drainTSBKs(*harness.m_control);
    }

    rf.join();

    // every call is gone with its voice channel; each request was set up and cancelled once, and each setup from the
    //  FNE was answered once with a voice channel held
    CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, 1003U));

    // A setup and a release are repeated unchanged while their windows run, so each is counted once by its bytes. The
    //  repeat is driven by the unit call clock, which the main loop advances one millisecond per iteration with no
    //  regard to how far the RF thread has got: a request the RF thread holds across enough iterations is repeated
    //  (as the call's setup retransmission requires), so the number of repeats depends on how the two threads
    //  interleave while the number of distinct setups does not. Every setup and release carries its own call and
    //  segment ID, so equal bytes are a repeat.
    const auto distinctWrites = [&](network::NET_SUBFUNC::ENUM subFunc, size_t before) {
        std::set<std::vector<uint8_t>> distinct;
        size_t index = 0U;
        for (const auto& write : harness.network()->roamingWrites()) {
            if (write.subFunc == subFunc && index++ >= before) {
                distinct.insert(write.data);
            }
        }
        return distinct.size();
    };
    CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP).size() - setupsBefore >= ITERATIONS);
    CHECK(distinctWrites(network::NET_SUBFUNC::ROAM_CALL_SETUP, setupsBefore) == ITERATIONS);
    CHECK(distinctWrites(network::NET_SUBFUNC::ROAM_CALL_RELEASE, releasesBefore) == ITERATIONS);
    const std::vector<CallMessage> results = callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
    REQUIRE(results.size() - resultsBefore == ITERATIONS);
    CHECK(std::all_of(results.begin() + resultsBefore, results.end(), [](const CallMessage& msg) { return msg.result == CallResult::SUCCESS; }));
}

TEST_CASE("P25 voice channel permit is read as one unit while the RPC thread replaces it",
    "[p25][host][roaming][u2u][permit][concurrency]")
{
    const TSBKSiteDataGuard siteDataGuard;
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    P25HostHarness voice(false, true, localPort, 2U, false, false, true);
    HostTestHooks::p25SetSiteData(*voice.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));

    // two complete unit-to-unit permits between WUIDs 9000000 and 9000001, whose roamers are homed in different systems
    const auto permitOf = [](uint32_t sysId, uint32_t srcUnitId, uint32_t dstUnitId) {
        json::object req = unitToUnitPermit(9000001U, 9000000U);
        setPermitField(req, "roamPoolStart", 9000000U);
        setPermitField(req, "roamPoolEnd", 9000010U);
        setPermitField(req, "roamWuid", 9000000U);
        setPermitField(req, "roamNetId", 0xBB800U);
        setPermitField(req, "roamSysId", sysId);
        setPermitField(req, "roamUnitId", srcUnitId);
        setPermitField(req, "roamDstWuid", 9000001U);
        setPermitField(req, "roamDstNetId", 0xBB800U);
        setPermitField(req, "roamDstSysId", sysId);
        setPermitField(req, "roamDstUnitId", dstUnitId);
        return req;
    };
    const json::object permitA = permitOf(0x002U, 1002U, 1005U);
    const json::object permitB = permitOf(0x003U, 2002U, 2005U);
    json::object first = permitA;
    REQUIRE(HostTestHooks::p25PermitTG(*voice.m_control, first));

    const uint32_t REPLACEMENTS = 4000U;
    std::atomic<bool> start(false);
    std::atomic<bool> done(false);
    std::atomic<uint32_t> refused(0U);

    // the RPC thread: once the RF thread has read the first permit, the control channel alternates the two permits a
    //  fixed number of times (a count, not a time, so the work done does not depend on the machine's load)
    std::thread rpc([&]() {
        while (!start.load()) {
            std::this_thread::yield();
        }

        for (uint32_t i = 0U; i < REPLACEMENTS; i++) {
            json::object req = ((i & 1U) != 0U) ? permitA : permitB;
            if (!HostTestHooks::p25PermitTG(*voice.m_control, req)) {
                refused++;
            }
        }

        done.store(true);
    });

    // the RF thread: every naming of RF voice from the roamer is the whole of one permit, never parts of both; it
    //  reads at least once before the RPC thread starts and keeps reading until the RPC thread is done
    uint32_t reads = 0U;
    uint32_t mixed = 0U;
    do {
        p25::UnitNaming naming;
        const bool named = HostTestHooks::p25RfUnitVoiceNaming(*voice.m_control, 9000000U, 9000001U, naming);
        const bool isA = named && naming.srcId == 1002U && naming.dstId == 1005U && naming.sysId == 0x002U;
        const bool isB = named && naming.srcId == 2002U && naming.dstId == 2005U && naming.sysId == 0x003U;
        if (!isA && !isB) {
            mixed++;
        }

        reads++;
        start.store(true);
    } while (!done.load());

    rpc.join();

    CHECK(refused.load() == 0U);
    CHECK(reads > 0U);
    CHECK(mixed == 0U);
}

TEST_CASE("P25 unit call control voice names each party by its home identity on the voice channel", "[p25][host][roaming][u2u][voice]")
{
    using network::roaming::SUID;
    const TSBKSiteDataGuard siteDataGuard;

    // a voice channel with no WUID table of its own learns the parties with the permit
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    P25HostHarness voice(false, true, localPort, 2U, false, false, true);
    voice.network()->activateForTest();
    HostTestHooks::p25SetSiteData(*voice.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));

    // writes an RF voice LC from srcId to dstId and returns its network control byte
    const auto rfVoice = [&](uint32_t srcId, uint32_t dstId) {
        p25::lc::LC lc;
        lc.setLCO(p25::defines::LCO::PRIVATE);
        lc.setGroup(false);
        lc.setSrcId(srcId);
        lc.setDstId(dstId);
        const uint32_t before = voice.network()->voiceWriteCount();
        HostTestHooks::p25WriteVoiceNetwork(*voice.m_control, lc);
        REQUIRE(voice.network()->voiceWriteCount() == before + 1U);
        return voice.network()->lastVoiceControlByte();
    };

    SECTION("Roamer_Here_And_A_Unit_Of_A_Third_System") {
        // roamer $BB800.$002.1002 holds WUID 9000000 here and talks first; the far unit $BB800.$004.2000 has no
        //  address, so the grant is held under the roamer's address and the permit lists the far unit first
        json::object req = unitToUnitPermit(9000000U, 0U);
        setPermitField(req, "roamPoolStart", 9000000U);
        setPermitField(req, "roamPoolEnd", 9000010U);
        setPermitField(req, "roamNetId", 0xBB800U);
        setPermitField(req, "roamSysId", 0x004U);
        setPermitField(req, "roamUnitId", 2000U);
        setPermitField(req, "roamDstWuid", 9000000U);
        setPermitField(req, "roamDstNetId", 0xBB800U);
        setPermitField(req, "roamDstSysId", 0x002U);
        setPermitField(req, "roamDstUnitId", 1002U);
        REQUIRE(HostTestHooks::p25PermitTG(*voice.m_control, req));

        // RF voice from the roamer: only the talker is flagged, the listener of the third system goes by its Unit ID
        CHECK(rfVoice(9000000U, 0U) == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_U2U));
        CHECK(voice.network()->lastVoiceLC().getSrcId() == 1002U);
        CHECK(voice.network()->lastVoiceLC().getDstId() == 2000U);
        CHECK(voice.network()->lastVoiceLC().getSysId() == 0x002U);

        // network voice from the far unit names the roamer by its bare Unit ID; it is admitted only beside a flagged
        //  source, and the far unit is aired with source address 0 (and its explicit identity)
        CHECK(HostTestHooks::p25IsPermittedNetworkTarget(*voice.m_control, 1002U, false, 0xBB800U, 0x004U, true));
        CHECK_FALSE(HostTestHooks::p25IsPermittedNetworkTarget(*voice.m_control, 1002U, false, 0U, 0U, false));
        CHECK(voice.m_control->networkSourceToAir(SUID{ 0xBB800U, 0x004U, 2000U }) == 0U);
        CHECK(voice.m_control->isPermitted(0U, 9000000U, false));
    }

    SECTION("Roamers_Of_One_Home_System_Are_Both_Flagged") {
        json::object req = unitToUnitPermit(9000001U, 9000000U);
        setPermitField(req, "roamPoolStart", 9000000U);
        setPermitField(req, "roamPoolEnd", 9000010U);
        setPermitField(req, "roamWuid", 9000000U);
        setPermitField(req, "roamNetId", 0xBB800U);
        setPermitField(req, "roamSysId", 0x002U);
        setPermitField(req, "roamUnitId", 1002U);
        setPermitField(req, "roamDstWuid", 9000001U);
        setPermitField(req, "roamDstNetId", 0xBB800U);
        setPermitField(req, "roamDstSysId", 0x002U);
        setPermitField(req, "roamDstUnitId", 1005U);
        REQUIRE(HostTestHooks::p25PermitTG(*voice.m_control, req));

        CHECK(rfVoice(9000000U, 9000001U) == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID | network::NET_CTRL_U2U));
        CHECK(voice.network()->lastVoiceLC().getSrcId() == 1002U);
        CHECK(voice.network()->lastVoiceLC().getDstId() == 1005U);
    }

    SECTION("Foreign_Unit_Elsewhere_And_Own_Unit") {
        // own unit 1001 holds the grant; the far unit $BB800.$003.2000 has no address here
        json::object req = unitToUnitPermit(1001U, 0U);
        setPermitField(req, "roamNetId", 0xBB800U);
        setPermitField(req, "roamSysId", 0x003U);
        setPermitField(req, "roamUnitId", 2000U);
        REQUIRE(HostTestHooks::p25PermitTG(*voice.m_control, req));

        // RF voice from the own unit flags the far unit as the destination
        CHECK(rfVoice(1001U, 0U) == (network::NET_CTRL_DST_SUID | network::NET_CTRL_U2U));
        CHECK(voice.network()->lastVoiceLC().getSrcId() == 1001U);
        CHECK(voice.network()->lastVoiceLC().getDstId() == 2000U);
        CHECK(voice.network()->lastVoiceLC().getSysId() == 0x003U);

        // network voice to the own unit is admitted; the far unit is a destination only with its home system
        CHECK(HostTestHooks::p25IsPermittedNetworkTarget(*voice.m_control, 1001U, false, 0U, 0U));
        CHECK_FALSE(HostTestHooks::p25IsPermittedNetworkTarget(*voice.m_control, 2000U, false, 0U, 0U));
        CHECK(HostTestHooks::p25IsPermittedNetworkTarget(*voice.m_control, 2000U, true, 0xBB800U, 0x003U));
        CHECK_FALSE(HostTestHooks::p25IsPermittedNetworkTarget(*voice.m_control, 2000U, true, 0xBB800U, 0x004U));
    }
}

/** @brief Group $BB800.$002.$01F4, homed in another system of this WACN. */
static const network::roaming::SGID GROUP_HOMED_ELSEWHERE = { 0xBB800U, 0x002U, 0x01F4U };

/**
 * @brief Prepares a networked trunking harness whose FNE link negotiated P25 roaming, with a roaming group map.
 * @param harness Harness (built with a network and duplex).
 * @param map roamingGroupMap YAML document.
 */
static void prepareGroupMobility(P25HostHarness& harness, const std::string& map = "roamingGroupMap:\n  - BB800.002.01F4=600\n")
{
    prepareMobility(harness);
    yaml::Node root;
    REQUIRE(yaml::Parse(root, map));
    REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], false));
}

/**
 * @brief Delivers a host group status from the FNE (an answer to the last report, or an unsolicited push).
 * @param harness Harness.
 * @param subFunc ROAM_HOST_GRP_AFFIL_RSP or ROAM_HOST_GRP_STATUS.
 * @param status Group status.
 * @param profile Group service profile.
 * @param sgid Group.
 */
static void answerGroup(P25HostHarness& harness, uint8_t subFunc, uint8_t status,
    const network::roaming::GroupServiceProfile& profile = network::roaming::GroupServiceProfile(),
    const network::roaming::SGID& sgid = GROUP_HOMED_ELSEWHERE)
{
    network::roaming::RoamingMessage msg;
    msg.subFunc = subFunc;
    msg.sgid = sgid;
    msg.groupStatus = status;
    msg.profile = profile;
    if (subFunc == network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP) {
        msg.txnId = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL).txnId;
    }
    injectRoaming(harness, msg);
}

/**
 * @brief Builds an independently encoded GRP_V_REQ ISP TSBK (TIA-102.AABC-D 6.1.4).
 * @param srcId Source address.
 * @param dstId Group address.
 * @param emergency Emergency flag.
 * @param encrypted Protected (encrypted) flag.
 * @param raw The buffer to store the constructed TSBK.
 */
static void buildGroupVoiceRequest(uint32_t srcId, uint32_t dstId, bool emergency, bool encrypted, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_GRP_VCH;
    raw[1U] = p25::defines::MFG_STANDARD;
    raw[2U] = (emergency ? 0x80U : 0x00U) | (encrypted ? 0x40U : 0x00U) | 0x04U;  // Service Options (priority 4)
    SET_UINT16(dstId, raw, 5U);                                                    // Group Address
    SET_UINT24(srcId, raw, 7U);                                                    // Source Address
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/**
 * @brief Returned by groupVoiceDenyReason() when no deny was aired and the request waits on the FNE's grant, having
 *  passed every check; outside the 8-bit reason code field.
 */
static const uint32_t ASKED_THE_FNE = 0x100U;
/** @brief Returned by groupVoiceDenyReason() when no deny was aired and no request is pending at the FNE. */
static const uint32_t NOTHING_DONE = 0x101U;

/**
 * @brief Sends a group voice request and returns the reason of the deny it drew.
 * @param harness Harness.
 * @param srcId Source address.
 * @param dstId Group address.
 * @param emergency Emergency flag.
 * @param encrypted Protected (encrypted) flag.
 * @returns uint32_t Deny reason aired; otherwise, ASKED_THE_FNE or NOTHING_DONE.
 */
static uint32_t groupVoiceDenyReason(P25HostHarness& harness, uint32_t srcId, uint32_t dstId, bool emergency, bool encrypted)
{
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    buildGroupVoiceRequest(srcId, dstId, emergency, encrypted, raw);
    HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
    std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
    const std::vector<uint8_t>* deny = findTSBK(tsbks, p25::defines::TSBKO::OSP_DENY_RSP);
    if (deny == nullptr) {
        uint32_t netSrcId = 0U;
        uint8_t roamFlags = 0U;
        network::roaming::SGID sgid;
        return HostTestHooks::p25GroupCallRequest(*harness.m_control, srcId, dstId, netSrcId, roamFlags, sgid) ? ASKED_THE_FNE :
            NOTHING_DONE;
    }
    return (*deny)[3U];
}

/**
 * @brief Affiliates home unit 1001 to GROUP_HOMED_ELSEWHERE on talkgroup 600 through a REGISTERED answer.
 * @param harness Harness prepared by prepareGroupMobility().
 * @param profile Group service profile the FNE answers with.
 */
static void acceptHomedElsewhere(P25HostHarness& harness, const network::roaming::GroupServiceProfile& profile)
{
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1001U, 0xBB800U, 0x002U, 0x01F4U)));
    answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, network::roaming::RoamGroupStatus::REGISTERED, profile);
    REQUIRE(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 600U));
    drainTSBKs(*harness.m_control);
}

TEST_CASE("P25 affiliation to a group homed elsewhere waits for the FNE and is accepted once registered", "[p25][host][roaming][group][hostgroup]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);
    p25::RoamingGroupClient* client = HostTestHooks::p25RoamingGroupClient(*harness.m_control);
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);

    std::vector<std::vector<uint8_t>> tsbks;
    std::vector<ExtGroupAffRsp> rsps;

    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1001U, 0xBB800U, 0x002U, 0x01F4U)));
    drainFrames(*harness.m_control, tsbks, rsps);
    CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP) != nullptr);
    CHECK(rsps.empty());
    CHECK_FALSE(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 600U));
    CHECK(client->isPending(1001U));

    // HOST_GRP_AFFIL: SGID $BB800.$002.$01F4, unit by its registration identity $BB800.$001.$0003E9
    REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 1U);
    const std::vector<uint8_t> expected = { 0x0BU, 0xB8U, 0x00U, 0x00U, 0x02U, 0x01U, 0xF4U, 0x0BU, 0xB8U, 0x00U, 0x00U, 0x01U, 0x00U, 0x03U, 0xE9U };
    const std::vector<uint8_t>& report = harness.network()->roamingWrites().back().data;
    REQUIRE(report.size() == MSG_ROAM_HOST_GRP_REPORT_LEN);
    CHECK(report[0U] == ROAM_VERSION);
    CHECK(std::vector<uint8_t>(report.begin() + 6, report.end()) == expected);

    // an SU retry while pending is quieted again and reported once
    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1001U, 0xBB800U, 0x002U, 0x01F4U)));
    drainFrames(*harness.m_control, tsbks, rsps);
    CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP) != nullptr);
    CHECK(rsps.empty());
    CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 1U);

    // a registration in flight answers nothing on air
    answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, RoamGroupStatus::REGISTERING);
    drainFrames(*harness.m_control, tsbks, rsps);
    CHECK(rsps.empty());
    CHECK(client->isPending(1001U));

    // the pushed registration accepts the unit on the mapped talkgroup, naming the group by its home identity
    GroupServiceProfile secure;
    secure.present = ROAM_GSP_SEC;
    secure.security = ROAM_GSP_SEC_SECURE;
    answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_STATUS, RoamGroupStatus::REGISTERED, secure);
    drainFrames(*harness.m_control, tsbks, rsps);
    REQUIRE(rsps.size() == 1U);
    CHECK(rsps[0U].srcId == 1001U);
    CHECK(rsps[0U].response == p25::defines::ResponseCode::ACCEPT);
    CHECK(rsps[0U].netId == 0xBB800U);
    CHECK(rsps[0U].sysId == 0x002U);
    CHECK(rsps[0U].groupId == 0x01F4U);
    CHECK(rsps[0U].dstId == 600U);
    CHECK(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 600U));
    CHECK_FALSE(client->isPending(1001U));

    // a group already registered is accepted at once, and the unit is still reported
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1002U) == 1002U);
    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1002U, 0xBB800U, 0x002U, 0x01F4U)));
    drainFrames(*harness.m_control, tsbks, rsps);
    REQUIRE(rsps.size() == 1U);
    CHECK(rsps[0U].response == p25::defines::ResponseCode::ACCEPT);
    CHECK(rsps[0U].dstId == 600U);
    CHECK(HostTestHooks::p25IsGroupAff(*harness.m_control, 1002U, 600U));
    CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 2U);

    // a group of this system is unchanged: abbreviated response, nothing reported
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1003U) == 1003U);
    const size_t writes = harness.network()->roamingWrites().size();
    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1003U, 0xBB800U, 0x001U, 500U)));
    drainFrames(*harness.m_control, tsbks, rsps);
    CHECK(rsps.empty());
    CHECK(findTSBK(tsbks, p25::defines::TSBKO::IOSP_GRP_AFF) != nullptr);
    CHECK(HostTestHooks::p25IsGroupAff(*harness.m_control, 1003U, 500U));
    CHECK(harness.network()->roamingWrites().size() == writes);
}

TEST_CASE("P25 acknowledgement of an affiliation waiting on the group home names the SU by its SUID", "[p25][host][roaming][group][hostgroup][ack]")
{
    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);

    std::vector<std::vector<uint8_t>> tsbks;
    std::vector<ExtGroupAffRsp> rsps;

    /*
    ** ACK_RSP_FNE, AIV=1/EX=1 (TIA-102.AABC-E 6.2.1.1, Figures 6.2.1-1 and 6.2.1-2): octet 0 LB=1, P=0, opcode
    ** %100000 = $A0; octet 1 MFID $00; octet 2 AIV=1, EX=1, Service Type $28 (GRP_AFF) = $E8; octets 3-6 the target
    ** SU's WACN ID (20 bits) and System ID (12 bits); octets 7-9 the Target ID, its SUID Unit ID; octets 10-11 CRC.
    */
    auto checkAck = [&](const uint8_t (&expected)[10U]) {
        const std::vector<uint8_t>* ack = findTSBK(tsbks, p25::defines::TSBKO::IOSP_ACK_RSP);
        REQUIRE(ack != nullptr);
        for (uint32_t i = 0U; i < 10U; i++) {
            INFO("octet " << i);
            CHECK((*ack)[i] == expected[i]);
        }
        CHECK(edac::CRC::checkCCITT162(ack->data(), p25::defines::P25_TSBK_LENGTH_BYTES));
        CHECK(rsps.empty());
    };

    // roamer SUID $BB800.$002.1001 ($0003E9) holding WUID 9000000 ($895440) on site $BB800.$001:
    //  A0 00 E8 | BB 80 00 02 | 00 03 E9, not the site's $BB800.$001 with the WUID (BB 80 00 01 | 89 54 40)
    const uint8_t roamer[10U] = { 0xA0U, 0x00U, 0xE8U, 0xBBU, 0x80U, 0x00U, 0x02U, 0x00U, 0x03U, 0xE9U };
    // home SU 1001 of site $BB800.$001: its SUID Unit ID is its WUID, A0 00 E8 | BB 80 00 01 | 00 03 E9
    const uint8_t home[10U] = { 0xA0U, 0x00U, 0xE8U, 0xBBU, 0x80U, 0x00U, 0x01U, 0x00U, 0x03U, 0xE9U };

    for (const bool ackRequests : { false, true }) {
        DYNAMIC_SECTION("Roamer_" << (ackRequests ? "With" : "Without") << "_AckRequests") {
            const uint32_t wuid = registerRoamer(harness, 1001U);
            REQUIRE(wuid == 9000000U);
            HostTestHooks::p25SetAckTSBKRequests(*harness.m_control, ackRequests);

            REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(wuid, 0xBB800U, 0x002U, 0x01F4U)));
            drainFrames(*harness.m_control, tsbks, rsps);
            checkAck(roamer);
            CHECK(HostTestHooks::p25RoamingGroupClient(*harness.m_control)->isPending(wuid));
        }

        DYNAMIC_SECTION("Home_SU_" << (ackRequests ? "With" : "Without") << "_AckRequests") {
            REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
            HostTestHooks::p25SetAckTSBKRequests(*harness.m_control, ackRequests);

            REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1001U, 0xBB800U, 0x002U, 0x01F4U)));
            drainFrames(*harness.m_control, tsbks, rsps);
            checkAck(home);
            CHECK(HostTestHooks::p25RoamingGroupClient(*harness.m_control)->isPending(1001U));
        }
    }
}

TEST_CASE("P25 affiliation to a group homed elsewhere is refused or fails closed unless registered", "[p25][host][roaming][group][hostgroup]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);

    // the unit holds an affiliation to a group of this system first
    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1001U, 0xBB800U, 0x001U, 500U)));
    REQUIRE(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 500U));
    drainTSBKs(*harness.m_control);

    std::vector<std::vector<uint8_t>> tsbks;
    std::vector<ExtGroupAffRsp> rsps;
    // a group this site cannot serve now is denied with the null group address (TIA-102.AABD-B 6.7.2.1 d), never
    //  AFF_FAIL, whose group address the SU would take as its WGID (6.7.2.2 c)
    uint8_t expected = p25::defines::ResponseCode::DENY;

    SECTION("not capable") {
        harness.network()->deactivateRoamingForTest();
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1001U, 0xBB800U, 0x002U, 0x01F4U)));
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 0U);
        drainFrames(*harness.m_control, tsbks, rsps);
    }

    SECTION("answered") {
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1001U, 0xBB800U, 0x002U, 0x01F4U)));
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 1U);
        drainTSBKs(*harness.m_control);
        // the prior affiliation stays while the group home is asked
        CHECK(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 500U));

        SECTION("disallowed") {
            answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, RoamGroupStatus::DISALLOWED);
            expected = p25::defines::ResponseCode::REFUSED;
        }
        SECTION("unknown group") {
            answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_STATUS, RoamGroupStatus::UNKNOWN);
            expected = p25::defines::ResponseCode::REFUSED;
        }
        SECTION("unreachable group home") {
            answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, RoamGroupStatus::UNREACHABLE);
        }
        SECTION("rejected by the FNE") {
            answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, RoamGroupStatus::REJECTED);
        }
        SECTION("FNE without host group mobility") {
            RoamingMessage gen;
            gen.subFunc = network::NET_SUBFUNC::ROAM_GEN_RSP;
            gen.txnId = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL).txnId;
            gen.rejectedSubFunc = network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL;
            gen.result = RoamResult::GEN_PROC_UNSUPPORTED;
            injectRoaming(harness, gen);
        }
        SECTION("no answer") {
            HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_DEFAULT_HOME_TIMEOUT_MS - 1U);
            drainFrames(*harness.m_control, tsbks, rsps);
            CHECK(rsps.empty());
            HostTestHooks::p25ClockU2U(*harness.m_control, 1U);
        }
        bool linkUp = true;
        SECTION("FNE link lost") {
            // nothing can be sent; the FNE drops this host's reports with the link
            harness.network()->deactivateRoamingForTest();
            HostTestHooks::p25ClockU2U(*harness.m_control, 1U);
            linkUp = false;
        }

        // the FNE stops counting the unit
        if (linkUp) {
            const RoamingMessage removal = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL);
            CHECK(removal.sgid == GROUP_HOMED_ELSEWHERE);
            CHECK(removal.suid == SUID({ 0xBB800U, 0x001U, 1001U }));
        }
        drainFrames(*harness.m_control, tsbks, rsps);
    }

    REQUIRE(rsps.size() == 1U);
    CHECK(rsps[0U].response == expected);
    CHECK(rsps[0U].dstId == 0U);
    CHECK(rsps[0U].groupId == 0x01F4U);

    /*
    ** Extended GRP_AFF_RSP (TIA-102.AABC-E Figure 6.2.8-2) to unit 1001: header LLID the target address, header
    ** octets 8-9 the group WACN ID (b19-b4) $BB80; first data block octet 0 WACN ID (b3-b0) 0 and System ID
    ** (b11-b8) 0, octet 1 System ID $02, octets 2-3 Group ID $01F4, octets 4-5 Announcement Group Address (this
    ** site's $FFFE), octets 6-7 Group Address (null), octet 8 GAV in b1-b0 (%10 AFF_DENY, %11 AFF_REFUSED).
    */
    CHECK(rsps[0U].srcId == 1001U);
    CHECK(rsps[0U].netId == 0xBB800U);
    REQUIRE(rsps[0U].block.size() == p25::defines::P25_PDU_UNCONFIRMED_LENGTH_BYTES);
    const uint8_t block[8U] = { 0x00U, 0x02U, 0x01U, 0xF4U, 0xFFU, 0xFEU, 0x00U, 0x00U };
    for (uint32_t i = 0U; i < 8U; i++) {
        INFO("data octet " << i);
        CHECK(rsps[0U].block[i] == block[i]);
    }
    CHECK((rsps[0U].block[8U] & 0x03U) == expected);

    CHECK_FALSE(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 600U));
    // an affiliation that is not accepted removes the prior one
    CHECK_FALSE(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 500U));
    CHECK_FALSE(HostTestHooks::p25RoamingGroupClient(*harness.m_control)->isPending(1001U));
}

TEST_CASE("P25 site refuses a second group homed elsewhere on one local talkgroup", "[p25][host][roaming][group][hostgroup]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness, "roamingGroupMap:\n  - BB800.002.01F4=600\n  - BB800.003.01F4=600\n");
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1002U) == 1002U);

    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1001U, 0xBB800U, 0x002U, 0x01F4U)));
    drainTSBKs(*harness.m_control);

    std::vector<std::vector<uint8_t>> tsbks;
    std::vector<ExtGroupAffRsp> rsps;

    SECTION("while the first is pending") {
    }
    SECTION("once the first is accepted") {
        answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, RoamGroupStatus::REGISTERED);
        drainFrames(*harness.m_control, tsbks, rsps);
        REQUIRE(rsps.size() == 1U);
        REQUIRE(rsps[0U].response == p25::defines::ResponseCode::ACCEPT);
    }

    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1002U, 0xBB800U, 0x003U, 0x01F4U)));
    drainFrames(*harness.m_control, tsbks, rsps);
    REQUIRE(rsps.size() == 1U);
    CHECK(rsps[0U].response == p25::defines::ResponseCode::DENY);
    CHECK(rsps[0U].sysId == 0x003U);
    CHECK(rsps[0U].dstId == 0U);
    CHECK_FALSE(HostTestHooks::p25IsGroupAff(*harness.m_control, 1002U, 600U));
    CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 1U);
}

TEST_CASE("P25 group voice on a group homed elsewhere follows its registration and group service profile", "[p25][host][roaming][group][hostgroup]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);
    GroupServiceProfile profile;

    SECTION("secure only") {
        profile.present = ROAM_GSP_SEC;
        profile.security = ROAM_GSP_SEC_SECURE;
        acceptHomedElsewhere(harness, profile);
        CHECK(groupVoiceDenyReason(harness, 1001U, 600U, false, false) == ReasonCode::DENY_PROTECT_OPTION_NOT_VALID);
        CHECK(groupVoiceDenyReason(harness, 1001U, 600U, false, true) == ASKED_THE_FNE);
    }

    SECTION("clear only") {
        profile.present = ROAM_GSP_SEC;
        profile.security = ROAM_GSP_SEC_CLEAR;
        acceptHomedElsewhere(harness, profile);
        CHECK(groupVoiceDenyReason(harness, 1001U, 600U, false, true) == ReasonCode::DENY_PROTECT_OPTION_NOT_VALID);
        CHECK(groupVoiceDenyReason(harness, 1001U, 600U, false, false) == ASKED_THE_FNE);
    }

    SECTION("emergency access only") {
        profile.present = ROAM_GSP_ACCESS;
        profile.access = 0U;
        acceptHomedElsewhere(harness, profile);
        CHECK(groupVoiceDenyReason(harness, 1001U, 600U, false, false) == ReasonCode::DENY_TGT_GROUP_NOT_AUTH);
        CHECK(groupVoiceDenyReason(harness, 1001U, 600U, true, false) == ASKED_THE_FNE);
    }

    SECTION("not emergency capable") {
        profile.present = ROAM_GSP_ECAP;
        profile.emergencyCapable = 0U;
        acceptHomedElsewhere(harness, profile);
        CHECK(groupVoiceDenyReason(harness, 1001U, 600U, true, false) == ReasonCode::DENY_CALL_OPTIONS_NOT_VALID);
        CHECK(groupVoiceDenyReason(harness, 1001U, 600U, false, false) == ASKED_THE_FNE);
    }

    SECTION("group home unreachable, then registered again") {
        acceptHomedElsewhere(harness, profile);
        CHECK(groupVoiceDenyReason(harness, 1001U, 600U, false, false) == ASKED_THE_FNE);
        answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_STATUS, RoamGroupStatus::UNREACHABLE);
        CHECK(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 600U));
        CHECK(groupVoiceDenyReason(harness, 1001U, 600U, false, false) == ReasonCode::DENY_NO_NET_RSRC_AVAIL);
        answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_STATUS, RoamGroupStatus::REGISTERED);
        CHECK(groupVoiceDenyReason(harness, 1001U, 600U, false, false) == ASKED_THE_FNE);
    }

    SECTION("group home deregisters the site") {
        acceptHomedElsewhere(harness, profile);
        answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_STATUS, RoamGroupStatus::HOME_DEREGISTERED);
        CHECK_FALSE(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 600U));
        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<ExtGroupAffRsp> rsps;
        drainFrames(*harness.m_control, tsbks, rsps);
        const std::vector<uint8_t>* query = findTSBK(tsbks, TSBKO::OSP_GRP_AFF_Q);
        REQUIRE(query != nullptr);
        CHECK(getUint24(query->data(), 4U) == 1001U);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL).sgid == GROUP_HOMED_ELSEWHERE);
    }
}

TEST_CASE("P25 answers to a group homed elsewhere sent off the RF thread do not use the last RF MFID", "[p25][host][roaming][group][hostgroup][mfid]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);
    std::vector<std::vector<uint8_t>> tsbks;
    std::vector<ExtGroupAffRsp> rsps;
    uint8_t lastMFId = MFG_HARRIS;

    // the group home's answer is delivered on the main loop; the last RF MFID then belongs to whichever unit
    //  transmitted last, here another manufacturer's unit, never to the unit whose request is answered
    SECTION("pending affiliation answered") {
        REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1001U, 0xBB800U, 0x002U, 0x01F4U)));
        drainTSBKs(*harness.m_control);

        SECTION("accepted") {
            HostTestHooks::p25SetLastMFId(*harness.m_control, MFG_HARRIS);
            answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, RoamGroupStatus::REGISTERED);
            drainFrames(*harness.m_control, tsbks, rsps);
            REQUIRE(rsps.size() == 1U);
            CHECK(rsps[0U].response == ResponseCode::ACCEPT);
            CHECK(rsps[0U].mfId == MFG_STANDARD);
            CHECK(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 600U));
        }

        SECTION("registration ended, last RF MFID $90") {
            // the MFID $90 (DVRS) registration belongs to the unit's own request; another unit's MFID $90 does not
            //  register a unit whose registration ended while the group home was asked
            HostTestHooks::p25UnitDereg(*harness.m_control, 1001U, false);
            drainTSBKs(*harness.m_control);
            const size_t regsBefore = harness.network()->unitRegProtocols().size();
            lastMFId = MFG_MOT;
            HostTestHooks::p25SetLastMFId(*harness.m_control, lastMFId);
            answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, RoamGroupStatus::REGISTERED);
            drainFrames(*harness.m_control, tsbks, rsps);
            CHECK_FALSE(HostTestHooks::p25IsUnitReg(*harness.m_control, 1001U));
            CHECK(harness.network()->unitRegProtocols().size() == regsBefore);
        }

        SECTION("registration ended, registration verified") {
            HostTestHooks::p25SetVerifyReg(*harness.m_control, true);
            HostTestHooks::p25SetDemandUnitRegForRefusedAff(*harness.m_control, true);
            HostTestHooks::p25UnitDereg(*harness.m_control, 1001U, false);
            drainTSBKs(*harness.m_control);
            HostTestHooks::p25SetLastMFId(*harness.m_control, MFG_HARRIS);
            answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, RoamGroupStatus::REGISTERED);
            drainFrames(*harness.m_control, tsbks, rsps);
            CHECK_FALSE(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 600U));

            const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
            REQUIRE(deny != nullptr);
            CHECK((*deny)[1U] == MFG_STANDARD);
            CHECK((*deny)[3U] == ReasonCode::DENY_REQ_UNIT_NOT_VALID);
            const std::vector<uint8_t>* cmd = findTSBK(tsbks, TSBKO::OSP_U_REG_CMD);
            REQUIRE(cmd != nullptr);
            CHECK((*cmd)[1U] == MFG_STANDARD);
            CHECK(getUint24(cmd->data(), 4U) == 1001U);
        }
    }

    SECTION("registration of an accepted group lost") {
        acceptHomedElsewhere(harness, GroupServiceProfile());
        HostTestHooks::p25SetLastMFId(*harness.m_control, MFG_HARRIS);
        answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_STATUS, RoamGroupStatus::HOME_DEREGISTERED);
        CHECK_FALSE(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 600U));
        drainFrames(*harness.m_control, tsbks, rsps);
        const std::vector<uint8_t>* query = findTSBK(tsbks, TSBKO::OSP_GRP_AFF_Q);
        REQUIRE(query != nullptr);
        CHECK((*query)[1U] == MFG_STANDARD);
        CHECK(getUint24(query->data(), 4U) == 1001U);
    }

    // the last RF MFID is neither read nor reset by the answer
    CHECK(HostTestHooks::p25LastMFId(*harness.m_control) == lastMFId);
}

TEST_CASE("P25 site keeps the FNE's count of its group affiliations current", "[p25][host][roaming][group][hostgroup]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);
    acceptHomedElsewhere(harness, GroupServiceProfile());
    REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 1U);

    SECTION("refresh") {
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_HOST_GRP_REFRESH_MS - 1U);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 1U);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1U);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 2U);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL).sgid == GROUP_HOMED_ELSEWHERE);
    }

    SECTION("local affiliation ends") {
        HostTestHooks::p25UnitDereg(*harness.m_control, 1001U, false);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL) == 1U);
        const RoamingMessage removal = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL);
        CHECK(removal.sgid == GROUP_HOMED_ELSEWHERE);
        CHECK(removal.suid == SUID({ 0xBB800U, 0x001U, 1001U }));
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_HOST_GRP_REFRESH_MS);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 1U);
    }

    SECTION("FNE link returns") {
        harness.network()->deactivateRoamingForTest();
        HostTestHooks::p25ClockU2U(*harness.m_control, 1U);
        CHECK(groupVoiceDenyReason(harness, 1001U, 600U, false, false) == p25::defines::ReasonCode::DENY_NO_NET_RSRC_AVAIL);

        harness.network()->activateRoamingForTest(0xBB800U, 0x001U);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1U);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 2U);
        answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, RoamGroupStatus::REGISTERED);
        CHECK(groupVoiceDenyReason(harness, 1001U, 600U, false, false) == ASKED_THE_FNE);
    }
}

/**
 * @brief Sends an abbreviated GRP_AFF_REQ and drains the frames it produced.
 * @param harness Harness.
 * @param srcId Source Address (WUID).
 * @param sysId Group home System ID.
 * @param groupId Group ID.
 * @param[out] tsbks Raw TSBK bytes of the drained TSDUs.
 * @param[out] rsps Extended Group Affiliation Responses.
 */
static void abbreviatedGroupAff(P25HostHarness& harness, uint32_t srcId, uint32_t sysId, uint16_t groupId,
    std::vector<std::vector<uint8_t>>& tsbks, std::vector<ExtGroupAffRsp>& rsps)
{
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    buildGroupAffRequest(srcId, sysId, groupId, raw);
    HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
    drainFrames(*harness.m_control, tsbks, rsps);
}

TEST_CASE("P25 abbreviated affiliation from a roamer names a group of this WACN by its System ID", "[p25][host][roaming][group][hostgroup]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    std::vector<std::vector<uint8_t>> tsbks;
    std::vector<ExtGroupAffRsp> rsps;
    const SGID unmapped = { 0xBB800U, 0x002U, 0x01F5U };

    SECTION("mapped group homed elsewhere is registered with its group home first") {
        prepareGroupMobility(harness);
        const uint32_t wuid = registerRoamer(harness, 1001U);

        abbreviatedGroupAff(harness, wuid, 0x002U, 0x01F4U, tsbks, rsps);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_ACK_RSP) != nullptr);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_GRP_AFF) == nullptr);
        CHECK(rsps.empty());
        CHECK_FALSE(HostTestHooks::p25IsGroupAff(*harness.m_control, wuid, 600U));
        CHECK(HostTestHooks::p25RoamingGroupClient(*harness.m_control)->isPending(wuid));

        // the group by this WACN and the request's System ID; the roamer by its home identity
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 1U);
        const RoamingMessage report = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL);
        CHECK(report.sgid == GROUP_HOMED_ELSEWHERE);
        CHECK(report.suid == SUID({ 0xBB800U, 0x002U, 1001U }));

        // the roamer is not registered in the group's home system, so the answer is in the extended format
        answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, RoamGroupStatus::REGISTERED);
        drainFrames(*harness.m_control, tsbks, rsps);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_GRP_AFF) == nullptr);
        REQUIRE(rsps.size() == 1U);
        CHECK(rsps[0U].srcId == wuid);
        CHECK(rsps[0U].response == ResponseCode::ACCEPT);
        CHECK(rsps[0U].netId == 0xBB800U);
        CHECK(rsps[0U].sysId == 0x002U);
        CHECK(rsps[0U].groupId == 0x01F4U);
        CHECK(rsps[0U].dstId == 600U);
        CHECK(HostTestHooks::p25IsGroupAff(*harness.m_control, wuid, 600U));
    }

    SECTION("unmapped group homed elsewhere is served on the same-numbered talkgroup once registered") {
        prepareGroupMobility(harness);
        const uint32_t wuid = registerRoamer(harness, 1001U);

        abbreviatedGroupAff(harness, wuid, 0x002U, 0x01F5U, tsbks, rsps);
        REQUIRE(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 1U);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL).sgid == unmapped);

        answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, RoamGroupStatus::REGISTERED, GroupServiceProfile(), unmapped);
        drainFrames(*harness.m_control, tsbks, rsps);
        REQUIRE(rsps.size() == 1U);
        CHECK(rsps[0U].response == ResponseCode::ACCEPT);
        CHECK(rsps[0U].dstId == 0x01F5U);
        CHECK(HostTestHooks::p25IsGroupAff(*harness.m_control, wuid, 0x01F5U));
    }

    SECTION("a group of this system stays local") {
        prepareGroupMobility(harness);
        const uint32_t wuid = registerRoamer(harness, 1001U);

        abbreviatedGroupAff(harness, wuid, 0x001U, 500U, tsbks, rsps);
        CHECK(rsps.empty());
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, TSBKO::IOSP_GRP_AFF);
        REQUIRE(rsp != nullptr);
        CHECK(((*rsp)[2U] & 0x03U) == ResponseCode::ACCEPT);
        CHECK(HostTestHooks::p25IsGroupAff(*harness.m_control, wuid, 500U));
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 0U);
    }

    SECTION("a home unit's abbreviated request is not reported") {
        prepareGroupMobility(harness);
        REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1002U) == 1002U);

        abbreviatedGroupAff(harness, 1002U, 0x002U, 0x01F4U, tsbks, rsps);
        CHECK(rsps.empty());
        CHECK(findTSBK(tsbks, TSBKO::IOSP_GRP_AFF) != nullptr);
        CHECK(HostTestHooks::p25IsGroupAff(*harness.m_control, 1002U, 0x01F4U));
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) == 0U);
    }
}

TEST_CASE("P25 accepted affiliation to a group homed elsewhere announces the group's own announcement group", "[p25][host][roaming][group][hostgroup]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const std::string map = "roamingGroupMap:\n  - BB800.002.01F4=600\n  - BB800.002.0100=700\n  - BB800.003.0001=600\n";
    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness, map);
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1002U) == 1002U);
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1003U) == 1003U);

    GroupServiceProfile profile;
    uint32_t expected = 0U;

    SECTION("no announcement group is announced as null") {
    }
    SECTION("a mapped announcement group homed elsewhere") {
        profile.present = ROAM_GSP_AGROUP;
        profile.announcementGroup = { 0xBB800U, 0x002U, 0x0100U };
        expected = 700U;
    }
    SECTION("an announcement group of this system") {
        profile.present = ROAM_GSP_AGROUP;
        profile.announcementGroup = { 0xBB800U, 0x001U, 0x0FFEU };
        expected = 0x0FFEU;
    }
    SECTION("an unmapped announcement group homed elsewhere") {
        profile.present = ROAM_GSP_AGROUP;
        profile.announcementGroup = { 0xBB800U, 0x003U, 0x0123U };
        expected = 0x0123U;
    }
    SECTION("an unmapped announcement group under strict groups") {
        yaml::Node root;
        REQUIRE(yaml::Parse(root, map));
        REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], true));
        profile.present = ROAM_GSP_AGROUP;
        profile.announcementGroup = { 0xBB800U, 0x003U, 0x0123U };
    }
    SECTION("an announcement group on the group's own talkgroup") {
        profile.present = ROAM_GSP_AGROUP;
        profile.announcementGroup = { 0xBB800U, 0x004U, 600U };
    }

    std::vector<std::vector<uint8_t>> tsbks;
    std::vector<ExtGroupAffRsp> rsps;

    // answered once the group home registered the group
    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1001U, 0xBB800U, 0x002U, 0x01F4U)));
    drainTSBKs(*harness.m_control);
    answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, RoamGroupStatus::REGISTERED, profile);
    drainFrames(*harness.m_control, tsbks, rsps);
    REQUIRE(rsps.size() == 1U);
    REQUIRE(rsps[0U].response == ResponseCode::ACCEPT);
    CHECK(rsps[0U].anncId == expected);

    // answered at once while the group is registered
    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1002U, 0xBB800U, 0x002U, 0x01F4U)));
    drainFrames(*harness.m_control, tsbks, rsps);
    REQUIRE(rsps.size() == 1U);
    REQUIRE(rsps[0U].response == ResponseCode::ACCEPT);
    CHECK(rsps[0U].anncId == expected);

    // an affiliation that is not accepted keeps this site's announcement group
    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1003U, 0xBB800U, 0x003U, 0x0001U)));
    drainFrames(*harness.m_control, tsbks, rsps);
    REQUIRE(rsps.size() == 1U);
    CHECK(rsps[0U].response == ResponseCode::DENY);
    CHECK(rsps[0U].anncId == 0xFFFEU);
}

/**
 * @brief Builds an independently encoded GRP_AFF_Q_RSP ISP TSBK (TIA-102.AABC-D 6.1.8).
 * @param srcId Source Address.
 * @param anncId Announcement Group Address.
 * @param groupId Group Address.
 * @param raw The buffer to store the constructed TSBK.
 */
static void buildGroupAffQueryResponse(uint32_t srcId, uint16_t anncId, uint16_t groupId, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::ISP_GRP_AFF_Q_RSP;
    raw[1U] = p25::defines::MFG_STANDARD;
    SET_UINT16(anncId, raw, 3U);                                                   // Announcement Group Address
    SET_UINT16(groupId, raw, 5U);                                                  // Group Address
    SET_UINT24(srcId, raw, 7U);                                                    // Source Address
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

TEST_CASE("P25 group affiliation query answer on a group homed elsewhere carries the group's announcement group", "[p25][host][roaming][group][hostgroup]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness, "roamingGroupMap:\n  - BB800.002.01F4=600\n  - BB800.002.0100=700\n");
    GroupServiceProfile profile;
    profile.present = ROAM_GSP_AGROUP;
    profile.announcementGroup = { 0xBB800U, 0x002U, 0x0100U };
    acceptHomedElsewhere(harness, profile);

    harness.m_control->control()->writeRF_TSDU_Grp_Aff_Q(1001U);
    drainTSBKs(*harness.m_control);

    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    SECTION("the announced announcement group is accepted") {
        buildGroupAffQueryResponse(1001U, 700U, 600U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, TSBKO::OSP_DENY_RSP) == nullptr);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_ACK_RSP) != nullptr);
        CHECK(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 600U));
    }

    SECTION("this site's announcement group is a mismatch") {
        buildGroupAffQueryResponse(1001U, 0xFFFEU, 600U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, TSBKO::OSP_DENY_RSP) != nullptr);
    }

    SECTION("while the group home is unreachable the announcement group is not compared") {
        answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_STATUS, RoamGroupStatus::UNREACHABLE);
        buildGroupAffQueryResponse(1001U, 700U, 600U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, TSBKO::OSP_DENY_RSP) == nullptr);
    }
}

TEST_CASE("P25 host behind an older FNE sends own-system voice in the base layout and never a roamer's home identity", "[p25][host][roaming][compat]")
{
    const TSBKSiteDataGuard siteDataGuard;
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    P25HostHarness harness(true, true, localPort, 1U, false, false, true);
    harness.network()->activateForTest();
    prepareRoaming(harness, true, {});

    // an older FNE answered the RPTC with the 1 byte payload $80: nothing negotiated, not capable
    harness.network()->setMasterP25CapableForTest(false);
    harness.network()->deactivateRoamingForTest();

    // an own-system group call: header identical to the base (BaseNetwork::createP25_MessageHdr at the base commit)
    p25::lc::LC lc;
    lc.setLCO(p25::defines::LCO::GROUP);
    lc.setGroup(true);
    lc.setSrcId(1001U);
    lc.setDstId(4001U);
    uint32_t before = harness.network()->voiceWriteCount();
    HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
    REQUIRE(harness.network()->voiceWriteCount() == before + 1U);
    CHECK(harness.network()->lastVoiceControlByte() == 0x00U);
    const std::vector<uint8_t> expected = { 0x50U, 0x32U, 0x35U, 0x44U, 0x00U, 0x00U, 0x03U, 0xE9U, 0x00U, 0x0FU, 0xA1U, 0x00U,
        0x01U, 0x00U, 0x00U, 0x00U, 0x0BU, 0xB8U, 0x00U, 0x00U, 0x00U, 0x00U, 0x05U, 0xB2U };
    CHECK(harness.network()->ldu1Header(harness.network()->lastVoiceLC(), harness.network()->lastVoiceControlByte()) == expected);
    CHECK(harness.network()->masterAcceptsP25Message(expected));

    // a roamer admitted before the link went to the older FNE is never named on it, not even as a local unit
    const uint32_t wuid = registerUnit(harness, 0xBB800U, 0x002U, 1001U);
    REQUIRE(wuid == 9000000U);
    lc.setSrcId(wuid);
    before = harness.network()->voiceWriteCount();
    HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
    REQUIRE(harness.network()->voiceWriteCount() == before + 1U);
    CHECK((harness.network()->lastVoiceControlByte() & network::NET_CTRL_SRC_SUID) == network::NET_CTRL_SRC_SUID);
    const std::vector<uint8_t> flagged = harness.network()->ldu1Header(harness.network()->lastVoiceLC(),
        harness.network()->lastVoiceControlByte());
    CHECK_FALSE(harness.network()->masterAcceptsP25Message(flagged));

    // a current FNE that did not negotiate roaming with this host (this host as a voice channel) takes it
    harness.network()->setMasterP25CapableForTest(true);
    CHECK(harness.network()->masterAcceptsP25Message(flagged));
}

TEST_CASE("P25 host behind a master that did not answer P25 roaming capable ignores the home identity flags and runs its access checks",
    "[p25][host][roaming][compat][acl]")
{
    using namespace p25::defines;

    const uint16_t hostPort = reserveLoopbackPort();
    const uint16_t senderPort = reserveLoopbackPort();
    REQUIRE(hostPort != 0U);
    REQUIRE(senderPort != 0U);
    REQUIRE(hostPort != senderPort);

    const uint32_t hostPeerId = 6041U;
    const uint32_t talkgroup = 212U;
    const uint32_t permittedSrc = 1001U;
    const uint32_t deniedSrc = 1002U;
    const uint32_t permittedDst = 1003U;
    const uint32_t deniedDst = 1004U;
    const uint8_t srcFlag = network::NET_CTRL_SRC_SUID;
    const uint8_t u2uDstFlag = network::NET_CTRL_DST_SUID | network::NET_CTRL_U2U;
    // home system named in the header of every flagged frame: another system, so a honoured flag would rename the party
    const uint32_t homeNetId = 0xBB800U;
    const uint32_t homeSysId = 0x911U;

    // an authoritative host with the RID and talkgroup ACLs enabled and no roaming configuration, as a voice
    //  channel, conventional or DVRS host has
    P25HostHarness harness(true, true, hostPort, hostPeerId, false, true, false, true);
    P25TestNetwork sender(senderPort, 6042U);
    harness.m_tidLookup.addEntry(admissionRule(talkgroup, {}));
    harness.m_ridLookup.addEntry(permittedSrc, true, "permitted source");
    harness.m_ridLookup.addEntry(permittedDst, true, "permitted destination");

    REQUIRE(harness.network() != nullptr);
    REQUIRE(harness.network()->activateLoopback("127.0.0.1", senderPort));
    REQUIRE(sender.activateLoopback("127.0.0.1", hostPort));

    // true when the packet admission accepts the first LDU1 of the stream (the host locks on to it)
    auto admitted = [&](uint32_t streamId, uint16_t seq, uint32_t srcId, uint32_t dstId, uint8_t controlByte, uint8_t lco) {
        REQUIRE(sender.sendP25LDU1Frame(hostPeerId, streamId, seq, srcId, dstId, controlByte, lco, homeNetId, homeSysId));
        for (uint32_t i = 0U; i < 10U; i++) {
            sender.clock(1U);
            harness.network()->clock(1U);
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return harness.network()->rxP25StreamId() == streamId;
    };

    // plays the stream's LDU2 and runs the host until the call is shown as network audio
    auto airs = [&](uint32_t streamId, uint16_t seq, uint32_t srcId, uint32_t dstId, uint8_t controlByte, uint8_t lco) {
        REQUIRE(sender.sendP25LDU2Frame(hostPeerId, streamId, seq, srcId, dstId, controlByte, lco, homeNetId, homeSysId));
        for (uint32_t i = 0U; i < 50U; i++) {
            sender.clock(1U);
            harness.network()->clock(1U);
            harness.m_control->clock();
            if (HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO)
                break;
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return HostTestHooks::p25NetState(*harness.m_control) == RS_NET_AUDIO;
    };

    SECTION("Source_Flag_Runs_The_RID_Check") {
        CHECK_FALSE(admitted(0x500501U, 1000U, deniedSrc, talkgroup, srcFlag, LCO::GROUP));
        REQUIRE(harness.network()->rxP25StreamId() == 0U);

        // a permitted source is an ordinary unit of this system: its Unit ID is shown as sent
        REQUIRE(admitted(0x500502U, 1001U, permittedSrc, talkgroup, srcFlag, LCO::GROUP));
        REQUIRE(airs(0x500502U, 1002U, permittedSrc, talkgroup, srcFlag, LCO::GROUP));
        CHECK(HostTestHooks::p25NetLastSrcId(*harness.m_control) == permittedSrc);
        CHECK(HostTestHooks::p25NetLastDstId(*harness.m_control) == talkgroup);
    }

    SECTION("Destination_Flag_Runs_The_Destination_RID_Check") {
        CHECK_FALSE(admitted(0x500511U, 1010U, permittedSrc, deniedDst, u2uDstFlag, LCO::PRIVATE));
        REQUIRE(harness.network()->rxP25StreamId() == 0U);

        // a permitted destination is an ordinary unit of this system: its Unit ID is shown as sent
        REQUIRE(admitted(0x500512U, 1011U, permittedSrc, permittedDst, u2uDstFlag, LCO::PRIVATE));
        REQUIRE(airs(0x500512U, 1012U, permittedSrc, permittedDst, u2uDstFlag, LCO::PRIVATE));
        CHECK(HostTestHooks::p25NetLastSrcId(*harness.m_control) == permittedSrc);
        CHECK(HostTestHooks::p25NetLastDstId(*harness.m_control) == permittedDst);
    }

    SECTION("Group_Destination_Flag_Is_An_Ordinary_Talkgroup") {
        // a group named by its home identity would be dropped as not served here; unflagged it is this talkgroup
        REQUIRE(admitted(0x500521U, 1020U, permittedSrc, talkgroup, network::NET_CTRL_DST_SUID, LCO::GROUP));
        REQUIRE(airs(0x500521U, 1021U, permittedSrc, talkgroup, network::NET_CTRL_DST_SUID, LCO::GROUP));
        CHECK(HostTestHooks::p25NetLastSrcId(*harness.m_control) == permittedSrc);
        CHECK(HostTestHooks::p25NetLastDstId(*harness.m_control) == talkgroup);
    }

    SECTION("Source_Flag_Runs_The_RID_Check_Past_Packet_Admission") {
        // frames that bypass the packet admission (a dedicated control channel, a locked stream) are checked again
        //  when the call starts; queued straight to the receive buffer they skip the admission here
        p25::lc::LC lc;
        lc.setLCO(LCO::GROUP);
        lc.setMFId(MFG_STANDARD);
        lc.setGroup(true);
        lc.setSrcId(deniedSrc);
        lc.setDstId(talkgroup);
        lc.setNetId(homeNetId);
        lc.setSysId(homeSysId);
        harness.network()->queueVoice(lc, DUID::LDU1, srcFlag);
        harness.network()->queueVoice(lc, DUID::LDU2, srcFlag);
        HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        CHECK(HostTestHooks::p25NetState(*harness.m_control) != RS_NET_AUDIO);
    }

    SECTION("Source_Flag_Is_Honoured_When_Capable") {
        // a roaming source is authorized by its home system, not by this site's RID ACL
        harness.network()->setMasterP25CapableForTest(true);
        CHECK(admitted(0x500531U, 1030U, deniedSrc, talkgroup, srcFlag, LCO::GROUP));
    }

    SECTION("Destination_Flag_Is_Honoured_When_Capable") {
        // a unit destination named by its home identity is not a RID of this site's ACL
        harness.network()->setMasterP25CapableForTest(true);
        CHECK(admitted(0x500541U, 1040U, permittedSrc, deniedDst, u2uDstFlag, LCO::PRIVATE));
    }
}

/**
 * @brief Builds the message header link control of network traffic on a group named by its home identity.
 * @param srcId Talker as the network names it.
 * @param sgid Group homed in another system.
 * @returns p25::lc::LC Link control.
 */
static p25::lc::LC networkGroupLC(uint32_t srcId, const network::roaming::SGID& sgid)
{
    p25::lc::LC lc;
    lc.setLCO(p25::defines::LCO::GROUP);
    lc.setMFId(p25::defines::MFG_STANDARD);
    lc.setGroup(true);
    lc.setSrcId(srcId);
    lc.setDstId(sgid.groupId);
    lc.setNetId(sgid.netId);
    lc.setSysId(sgid.sysId);
    return lc;
}

/**
 * @brief Queues the FNE's group voice grant for a group homed in another system, as writeGroupFloorGranted() sends it.
 * @param harness Harness.
 * @param srcId Talker as the network names it.
 * @param controlByte Message header party flags.
 * @param sgid Group.
 * @param talker Optional talker of a third system named in the talker SUID field.
 */
static void queueGroupFloorGrant(P25HostHarness& harness, uint32_t srcId, uint8_t controlByte,
    const network::roaming::SGID& sgid = GROUP_HOMED_ELSEWHERE, const network::roaming::SUID* talker = nullptr)
{
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    ::memset(raw, 0x00U, sizeof(raw));
    raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_GRP_VCH;
    raw[1U] = p25::defines::MFG_STANDARD;
    raw[2U] = 0x04U;                                                                // Service Options (priority 4)
    SET_UINT16(sgid.groupId, raw, 5U);                                              // Group Address
    SET_UINT24(srcId, raw, 7U);                                                     // Source Address
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    harness.network()->queueTSDU(networkGroupLC(srcId, sgid), raw, controlByte, talker);
    HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
}

/**
 * @brief Queues the FNE's grant denial for a group homed in another system, as writeGroupFloorDenied() sends it.
 * @param harness Harness.
 * @param srcId Talker as the network names it.
 * @param controlByte Message header party flags.
 * @param reason Group home's deny reason (GroupPttDeny::E) in header byte 13, or 0.
 * @param talker Optional talker of a third system named in the talker SUID field.
 */
static void queueGroupFloorDenial(P25HostHarness& harness, uint32_t srcId, uint8_t controlByte, uint8_t reason = 0U,
    const network::roaming::SUID* talker = nullptr)
{
    harness.network()->queueTDU(networkGroupLC(srcId, GROUP_HOMED_ELSEWHERE),
        network::NET_CTRL_GRANT_DEMAND | network::NET_CTRL_GRANT_DENIAL | controlByte, reason, talker);
    HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
}

/**
 * @brief Sends a group voice request and returns the TSBKs it drew.
 * @param harness Harness.
 * @param srcId Source address.
 * @param dstId Group address.
 * @returns std::vector<std::vector<uint8_t>> Trunking blocks written to the air.
 */
static std::vector<std::vector<uint8_t>> requestGroupVoice(P25HostHarness& harness, uint32_t srcId, uint32_t dstId)
{
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    buildGroupVoiceRequest(srcId, dstId, false, false, raw);
    HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
    return drainTSBKs(*harness.m_control);
}

/**
 * @brief Returns the reason of the deny among trunking blocks, or 0 when there is none.
 * @param tsbks Trunking blocks.
 * @returns uint8_t Deny reason, or 0.
 */
static uint8_t denyReasonOf(const std::vector<std::vector<uint8_t>>& tsbks)
{
    const std::vector<uint8_t>* deny = findTSBK(tsbks, p25::defines::TSBKO::OSP_DENY_RSP);
    return (deny != nullptr) ? (*deny)[3U] : 0U;
}

/**
 * @brief Finds the last standard group voice channel grant among trunking blocks.
 * @param tsbks Trunking blocks.
 * @returns const std::vector<uint8_t>* Grant TSBK bytes, or nullptr if there is none.
 */
static const std::vector<uint8_t>* findGroupGrant(const std::vector<std::vector<uint8_t>>& tsbks)
{
    const std::vector<uint8_t>* found = nullptr;
    for (const auto& tsbk : tsbks) {
        if ((tsbk[0U] & 0x3FU) == p25::defines::TSBKO::IOSP_GRP_VCH && tsbk[1U] == p25::defines::MFG_STANDARD) {
            found = &tsbk;
        }
    }

    return found;
}

/**
 * @brief Returns the group address of a group voice channel grant TSBK.
 * @param tsbk Trunking block bytes.
 * @returns uint32_t Group address (octets 5 - 6).
 */
static uint32_t grantGroupOf(const std::vector<uint8_t>& tsbk)
{
    const uint32_t groupId = GET_UINT16(tsbk.data(), 5U);
    return groupId;
}

/**
 * @brief Returns the source address of a group voice channel grant TSBK.
 * @param tsbk Trunking block bytes.
 * @returns uint32_t Source address (octets 7 - 9).
 */
static uint32_t grantSourceOf(const std::vector<uint8_t>& tsbk)
{
    const uint32_t srcId = GET_UINT24(tsbk.data(), 7U);
    return srcId;
}

/**
 * @brief Counts the group voice grants the host sent to the network.
 * @param harness Harness.
 * @returns size_t Number of IOSP_GRP_VCH TSDU writes.
 */
static size_t networkGroupGrantCount(P25HostHarness& harness)
{
    size_t count = 0U;
    for (const auto& write : harness.network()->tsduWrites()) {
        if (write.lco == p25::defines::TSBKO::IOSP_GRP_VCH)
            ++count;
    }
    return count;
}

TEST_CASE("P25 control channel host asks the FNE for group voice on a group homed elsewhere and grants only on its grant", "[p25][host][roaming][group][grpcall]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);
    harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(1U));
    acceptHomedElsewhere(harness, GroupServiceProfile());
    harness.network()->clearTSDUWrites();

    uint32_t netSrcId = 0U;
    uint8_t roamFlags = 0U;
    SGID sgid;

    SECTION("Request_Names_The_Group_And_Waits_For_The_FNE") {
        // own unit 1001 asks for talkgroup 600, which serves $BB800.$002.$01F4; nothing is granted or denied yet, and
        //  the request names the group and the requester as an own unit
        std::vector<std::vector<uint8_t>> tsbks = requestGroupVoice(harness, 1001U, 600U);
        CHECK(denyReasonOf(tsbks) == 0U);
        CHECK(findGroupGrant(tsbks) == nullptr);
        CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, 600U));
        REQUIRE(HostTestHooks::p25GroupCallRequest(*harness.m_control, 1001U, 600U, netSrcId, roamFlags, sgid));
        CHECK(netSrcId == 1001U);
        CHECK(roamFlags == (ROAM_GRANT_REQ_DST | ROAM_GRANT_REQ_SRC_OWN));
        CHECK(sgid == GROUP_HOMED_ELSEWHERE);

        // the radio's retry waits on the request already sent
        requestGroupVoice(harness, 1001U, 600U);
        CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 1U);

        // the FNE's grant puts the talker on a voice channel of talkgroup 600, held for the group; the grant is not
        //  sent to the network as this system's talkgroup 600
        queueGroupFloorGrant(harness, 1001U, network::NET_CTRL_DST_SUID);
        tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* grant = findGroupGrant(tsbks);
        REQUIRE(grant != nullptr);
        CHECK(grantGroupOf(*grant) == 600U);
        CHECK(grantSourceOf(*grant) == 1001U);
        CHECK(HostTestHooks::p25IsGranted(*harness.m_control, 600U));
        CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 0U);
        REQUIRE(HostTestHooks::p25GroupCallGrant(*harness.m_control, 600U, sgid));
        CHECK(sgid == GROUP_HOMED_ELSEWHERE);
        CHECK(networkGroupGrantCount(harness) == 0U);

        // the grant is never released on the network as talkgroup 600
        CHECK(HostTestHooks::p25GroupCallGrantReleased(*harness.m_control, 600U));
        CHECK_FALSE(HostTestHooks::p25GroupCallGrant(*harness.m_control, 600U, sgid));
    }

    SECTION("Third_System_Roamer_Is_Granted_And_Denied_By_The_Talker_SUID_Field") {
        // roamer $BB800.$003.77 asks through an FNE that carries the field; the FNE's grant and denial name it as
        //  Unit ID 0 with the field, which the host matches to the roamer's WUID
        harness.network()->setMasterP25CapableForTest(true);
        harness.network()->setMasterP25TalkerSuidForTest(true);
        const SUID roamer = { 0xBB800U, 0x003U, 77U };
        const p25::lookups::P25WuidLookup::SUID home = { roamer.netId, roamer.sysId, roamer.unitId };
        const uint32_t wuid = HostTestHooks::p25WuidLookup(*harness.m_control)->allocate(home);
        REQUIRE(wuid != 0U);
        p25::GroupCallControl* groupCall = HostTestHooks::p25GroupCall(*harness.m_control);
        groupCall->processRequest(wuid, 600U, GROUP_HOMED_ELSEWHERE, 0x04U);
        CHECK(denyReasonOf(drainTSBKs(*harness.m_control)) == 0U);
        REQUIRE(HostTestHooks::p25GroupCallRequest(*harness.m_control, wuid, 600U, netSrcId, roamFlags, sgid));
        CHECK(netSrcId == 77U);
        CHECK(roamFlags == ROAM_GRANT_REQ_DST);

        queueGroupFloorGrant(harness, 0U, network::NET_CTRL_DST_SUID, GROUP_HOMED_ELSEWHERE, &roamer);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* grant = findGroupGrant(tsbks);
        REQUIRE(grant != nullptr);
        CHECK(grantGroupOf(*grant) == 600U);
        CHECK(grantSourceOf(*grant) == wuid);
        CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 0U);
        CHECK(HostTestHooks::p25GroupCallGrantReleased(*harness.m_control, 600U));

        groupCall->processRequest(wuid, 600U, GROUP_HOMED_ELSEWHERE, 0x04U);
        drainTSBKs(*harness.m_control);
        queueGroupFloorDenial(harness, 0U, network::NET_CTRL_DST_SUID, GroupPttDeny::BUSY, &roamer);
        CHECK(denyReasonOf(drainTSBKs(*harness.m_control)) == ReasonCode::DENY_PTT_COLLIDE);
        CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 0U);
    }

    SECTION("Group_Voice_From_RF_Names_The_Group_Never_The_Local_Talkgroup") {
        p25::lc::LC lc;
        lc.setLCO(LCO::GROUP);
        lc.setGroup(true);
        lc.setSrcId(1001U);
        lc.setDstId(600U);
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
        CHECK(harness.network()->lastVoiceControlByte() == network::NET_CTRL_DST_SUID);
        CHECK(harness.network()->lastVoiceLC().getDstId() == 0x01F4U);
        CHECK(harness.network()->lastVoiceLC().getSrcId() == 1001U);
        CHECK(harness.network()->lastVoiceLC().getNetId() == 0xBB800U);
        CHECK(harness.network()->lastVoiceLC().getSysId() == 0x002U);
    }

    SECTION("Grant_Denial_Reason_From_The_Group_Home_Picks_The_Deny_Code") {
        const std::vector<std::pair<uint8_t, uint8_t>> cases = {
            { 0U, ReasonCode::DENY_PTT_COLLIDE },                                       // no reason given
            { GroupPttDeny::BUSY, ReasonCode::DENY_PTT_COLLIDE },
            { GroupPttDeny::PROTECTION, ReasonCode::DENY_PROTECT_OPTION_NOT_VALID },
            { GroupPttDeny::NOT_ALLOWED, ReasonCode::DENY_TGT_GROUP_NOT_AUTH },
            { GroupPttDeny::NO_SEGMENT, ReasonCode::DENY_NO_NET_RSRC_AVAIL },
            { GroupPttDeny::PREEMPTED, ReasonCode::DENY_PTT_COLLIDE },
            { 0x7FU, ReasonCode::DENY_PTT_COLLIDE }                                     // undefined: as no reason
        };
        for (const auto& c : cases) {
            requestGroupVoice(harness, 1001U, 600U);
            queueGroupFloorDenial(harness, 1001U, network::NET_CTRL_DST_SUID, c.first);
            INFO("reason " << (uint32_t)c.first);
            CHECK(denyReasonOf(drainTSBKs(*harness.m_control)) == c.second);
            CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 0U);
            CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, 600U));
        }
    }

    SECTION("No_Answer_From_The_FNE_Times_Out") {
        requestGroupVoice(harness, 1001U, 600U);
        HostTestHooks::p25ClockU2U(*harness.m_control, p25::GROUP_CALL_ANSWER_TIMEOUT_MS - 100U);
        CHECK(denyReasonOf(drainTSBKs(*harness.m_control)) == 0U);
        HostTestHooks::p25ClockU2U(*harness.m_control, 200U);
        CHECK(denyReasonOf(drainTSBKs(*harness.m_control)) == ReasonCode::DENY_CALL_TIMEOUT);
        CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 0U);

        // a grant arriving after the timeout grants nothing
        queueGroupFloorGrant(harness, 1001U, network::NET_CTRL_DST_SUID);
        CHECK(findGroupGrant(drainTSBKs(*harness.m_control)) == nullptr);
        CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, 600U));
    }

    SECTION("Home_Unreachable_Without_A_Roaming_Link_Fails_Closed") {
        harness.network()->deactivateRoamingForTest();
        const std::vector<std::vector<uint8_t>> tsbks = requestGroupVoice(harness, 1001U, 600U);
        CHECK(denyReasonOf(tsbks) == ReasonCode::DENY_NO_NET_RSRC_AVAIL);
        CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 0U);
        CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, 600U));
    }

    SECTION("Second_Talker_During_The_Call_Also_Asks_The_FNE") {
        requestGroupVoice(harness, 1001U, 600U);
        queueGroupFloorGrant(harness, 1001U, network::NET_CTRL_DST_SUID);
        drainTSBKs(*harness.m_control);
        REQUIRE(HostTestHooks::p25IsGranted(*harness.m_control, 600U));

        // own unit 1002 joins the group, then keys up while the call holds the voice channel
        REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1002U) == 1002U);
        // the group is already registered with its home, so the affiliation is accepted at once
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1002U, 0xBB800U, 0x002U, 0x01F4U)));
        REQUIRE(HostTestHooks::p25IsGroupAff(*harness.m_control, 1002U, 600U));
        drainTSBKs(*harness.m_control);

        std::vector<std::vector<uint8_t>> tsbks = requestGroupVoice(harness, 1002U, 600U);
        CHECK(findGroupGrant(tsbks) == nullptr);
        CHECK(HostTestHooks::p25GroupCallRequest(*harness.m_control, 1002U, 600U, netSrcId, roamFlags, sgid));

        // granted by the FNE, the second talker goes to the voice channel already serving the call
        queueGroupFloorGrant(harness, 1002U, network::NET_CTRL_DST_SUID);
        tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* grant = findGroupGrant(tsbks);
        REQUIRE(grant != nullptr);
        CHECK(grantSourceOf(*grant) == 1002U);
    }

    SECTION("Own_Group_Is_Granted_Locally_As_Before") {
        // talkgroup 700 is a group of this system: an authoritative host grants it without asking the FNE
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1001U, 0xBB800U, 0x001U, 700U)));
        REQUIRE(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 700U));
        drainTSBKs(*harness.m_control);
        const std::vector<std::vector<uint8_t>> tsbks = requestGroupVoice(harness, 1001U, 700U);
        CHECK(findGroupGrant(tsbks) != nullptr);
        CHECK(HostTestHooks::p25IsGranted(*harness.m_control, 700U));
        CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 0U);
        CHECK_FALSE(HostTestHooks::p25GroupCallGrant(*harness.m_control, 700U, sgid));

        p25::lc::LC lc;
        lc.setLCO(LCO::GROUP);
        lc.setGroup(true);
        lc.setSrcId(1001U);
        lc.setDstId(700U);
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
        CHECK(harness.network()->lastVoiceControlByte() == 0x00U);
        CHECK(harness.network()->lastVoiceLC().getDstId() == 700U);
    }
}

/**
 * @brief Delivers a group call message from the FNE to the host.
 * @param harness Harness.
 * @param msg Message.
 */
static void injectGroupCall(P25HostHarness& harness, const network::roaming::GroupCallMessage& msg)
{
    uint8_t buffer[network::roaming::MSG_ROAM_GRP_CALL_MAX_LEN];
    const uint32_t length = network::roaming::P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer));
    REQUIRE(length > 0U);
    harness.network()->injectRoamingForTest(msg.subFunc, std::vector<uint8_t>(buffer, buffer + length));
}

/**
 * @brief Gets the host's RF resource reports to the FNE, in order.
 * @param harness Harness.
 * @returns std::vector<std::vector<uint8_t>> Encoded reports.
 */
static std::vector<std::vector<uint8_t>> hostRfReports(P25HostHarness& harness)
{
    std::vector<std::vector<uint8_t>> out;
    for (const auto& write : harness.network()->roamingWrites()) {
        if (write.subFunc == network::NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS)
            out.push_back(write.data);
    }
    return out;
}

TEST_CASE("P25 control channel host queues a group voice request the group home holds for a confirmed call, then grants or denies",
    "[p25][host][roaming][group][grpcall][confirmed]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);
    harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(1U));
    acceptHomedElsewhere(harness, GroupServiceProfile());
    harness.network()->activateUnitCallForTest();
    harness.network()->activateConfirmedGroupForTest();
    harness.network()->clearTSDUWrites();

    // own unit 1001 asks for talkgroup 600, which serves $BB800.$002.$01F4; the FNE names it by this system's identity
    requestGroupVoice(harness, 1001U, 600U);
    REQUIRE(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 1U);
    GroupCallMessage wait;
    wait.subFunc = network::NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT;
    wait.sgid = GROUP_HOMED_ELSEWHERE;
    wait.talker = SUID{ 0xBB800U, 0x001U, 1001U };

    SECTION("Queued_Then_Granted") {
        // most of the answer time passes before the group home holds the request
        HostTestHooks::p25ClockU2U(*harness.m_control, 8000U);
        drainTSBKs(*harness.m_control);
        injectGroupCall(harness, wait);

        // QUE_RSP: octet 2 service, octet 3 reason, octets 5-6 the talkgroup, octets 7-9 the requester
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* que = findTSBK(tsbks, TSBKO::OSP_QUE_RSP);
        REQUIRE(que != nullptr);
        CHECK(((*que)[2U] & 0x3FU) == TSBKO::IOSP_GRP_VCH);
        CHECK(((*que)[2U] & 0x80U) != 0U);
        CHECK((*que)[3U] == ReasonCode::QUE_CHN_RESOURCE_NOT_AVAIL);
        CHECK((((uint32_t)(*que)[5U] << 8) | (*que)[6U]) == 600U);
        CHECK(getUint24(que->data(), 7U) == 1001U);
        CHECK(denyReasonOf(tsbks) == 0U);
        CHECK(findGroupGrant(tsbks) == nullptr);
        CHECK(networkGroupGrantCount(harness) == 0U);

        // the answer timer started again: past the original 12 s nothing is denied
        HostTestHooks::p25ClockU2U(*harness.m_control, 8000U);
        CHECK(denyReasonOf(drainTSBKs(*harness.m_control)) == 0U);
        REQUIRE(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 1U);

        queueGroupFloorGrant(harness, 1001U, network::NET_CTRL_DST_SUID);
        tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* grant = findGroupGrant(tsbks);
        REQUIRE(grant != nullptr);
        CHECK(grantGroupOf(*grant) == 600U);
        CHECK(grantSourceOf(*grant) == 1001U);
    }

    SECTION("Queued_Then_Denied") {
        injectGroupCall(harness, wait);
        REQUIRE(findTSBK(drainTSBKs(*harness.m_control), TSBKO::OSP_QUE_RSP) != nullptr);
        queueGroupFloorDenial(harness, 1001U, network::NET_CTRL_DST_SUID, GroupPttDeny::BUSY);
        CHECK(denyReasonOf(drainTSBKs(*harness.m_control)) == ReasonCode::DENY_PTT_COLLIDE);
        CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 0U);
    }

    SECTION("Queued_Then_Timed_Out") {
        injectGroupCall(harness, wait);
        drainTSBKs(*harness.m_control);
        HostTestHooks::p25ClockU2U(*harness.m_control, p25::GROUP_CALL_ANSWER_TIMEOUT_MS + 100U);
        CHECK(denyReasonOf(drainTSBKs(*harness.m_control)) == ReasonCode::DENY_CALL_TIMEOUT);
    }

    SECTION("Floor_Wait_For_No_Pending_Request_Airs_Nothing") {
        // the same Unit ID named by the group's system is not this own unit's request
        GroupCallMessage other = wait;
        other.talker = SUID{ 0xBB800U, 0x002U, 1001U };
        injectGroupCall(harness, other);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::OSP_QUE_RSP) == nullptr);
        other = wait;
        other.sgid.groupId = 0x01F5U;
        injectGroupCall(harness, other);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::OSP_QUE_RSP) == nullptr);
        CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 1U);
    }
}

TEST_CASE("P25 control channel host reports its RF resource state only to an FNE that negotiated confirmed group calls",
    "[p25][host][roaming][group][grpcall][confirmed]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);
    harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(1U));
    harness.network()->activateUnitCallForTest();

    // not negotiated: nothing is sent
    HostTestHooks::p25ClockU2U(*harness.m_control, 100U);
    CHECK(hostRfReports(harness).empty());

    // negotiated: reported at once (a free voice channel), then only on change or after the refresh time
    harness.network()->activateConfirmedGroupForTest();
    HostTestHooks::p25ClockU2U(*harness.m_control, 100U);
    REQUIRE(hostRfReports(harness).size() == 1U);
    CHECK(hostRfReports(harness)[0U] == std::vector<uint8_t>({ 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x80U }));
    HostTestHooks::p25ClockU2U(*harness.m_control, p25::GROUP_CALL_RF_STATUS_REFRESH_MS - 200U);
    CHECK(hostRfReports(harness).size() == 1U);
    HostTestHooks::p25ClockU2U(*harness.m_control, 200U);
    CHECK(hostRfReports(harness).size() == 2U);
}

TEST_CASE("P25 control channel host queues a group voice request on its own system's talkgroup that its FNE holds for a confirmed call",
    "[p25][host][roaming][group][grpcall][confirmed]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);
    harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(1U));
    harness.network()->activateUnitCallForTest();
    harness.network()->activateConfirmedGroupForTest();
    drainTSBKs(*harness.m_control);

    // talkgroup 2001 of this system ($BB800.$001); the FNE names the own unit by this system's identity, as the plain
    //  GRANT_REQ carried it
    GroupCallMessage wait;
    wait.subFunc = network::NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT;
    wait.sgid = SGID{ 0xBB800U, 0x001U, 2001U };
    wait.talker = SUID{ 0xBB800U, 0x001U, 1001U };

    SECTION("Own_Unit_Queued") {
        injectGroupCall(harness, wait);

        // QUE_RSP: octet 2 service, octet 3 reason, octets 5-6 the talkgroup, octets 7-9 the requester
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* que = findTSBK(tsbks, TSBKO::OSP_QUE_RSP);
        REQUIRE(que != nullptr);
        CHECK(((*que)[2U] & 0x3FU) == TSBKO::IOSP_GRP_VCH);
        CHECK(((*que)[2U] & 0x80U) != 0U);
        CHECK((*que)[3U] == ReasonCode::QUE_CHN_RESOURCE_NOT_AVAIL);
        CHECK((((uint32_t)(*que)[5U] << 8) | (*que)[6U]) == 2001U);
        CHECK(getUint24(que->data(), 7U) == 1001U);
        CHECK(denyReasonOf(tsbks) == 0U);
        CHECK(findGroupGrant(tsbks) == nullptr);
        CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 0U);
    }

    SECTION("Roamer_Not_Registered_Here_Airs_Nothing") {
        // a roaming unit is named by its home identity, and only its WUID may go on air
        wait.talker = SUID{ 0xBB800U, 0x002U, 1001U };
        injectGroupCall(harness, wait);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::OSP_QUE_RSP) == nullptr);
    }
}

TEST_CASE("P25 control channel host reports RF unavailable while its one RF channel carries traffic when it is not a dedicated control channel",
    "[p25][host][roaming][group][grpcall][confirmed]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);
    harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(1U));
    harness.network()->activateUnitCallForTest();
    harness.network()->activateConfirmedGroupForTest();

    const std::vector<uint8_t> AVAILABLE = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x80U };
    const std::vector<uint8_t> UNAVAILABLE = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U };

    SECTION("Single_Host") {
        HostTestHooks::p25ConfigureRFGrantSteering(*harness.m_control, false, false);
        HostTestHooks::p25ClockU2U(*harness.m_control, 100U);
        REQUIRE(hostRfReports(harness).size() == 1U);
        CHECK(hostRfReports(harness).back() == AVAILABLE);

        // an RF call on the host's one channel: no voice channel can be granted
        HostTestHooks::p25SetRFCall(*harness.m_control, 1001U, 2001U);
        HostTestHooks::p25ClockU2U(*harness.m_control, 100U);
        REQUIRE(hostRfReports(harness).size() == 2U);
        CHECK(hostRfReports(harness).back() == UNAVAILABLE);

        HostTestHooks::p25ClearRFCall(*harness.m_control);
        HostTestHooks::p25ClockU2U(*harness.m_control, 100U);
        REQUIRE(hostRfReports(harness).size() == 3U);
        CHECK(hostRfReports(harness).back() == AVAILABLE);

        // network traffic on it as well
        HostTestHooks::p25SetNetState(*harness.m_control, RS_NET_AUDIO, 1002U, 2002U);
        HostTestHooks::p25ClockU2U(*harness.m_control, 100U);
        REQUIRE(hostRfReports(harness).size() == 4U);
        CHECK(hostRfReports(harness).back() == UNAVAILABLE);
        HostTestHooks::p25SetNetState(*harness.m_control, RS_NET_IDLE, 0U, 0U);
    }

    SECTION("Dedicated_Control_Channel") {
        // a dedicated control channel grants from its voice channel pool whatever its own RF state
        HostTestHooks::p25ConfigureRFGrantSteering(*harness.m_control, false, true);
        HostTestHooks::p25ClockU2U(*harness.m_control, 100U);
        HostTestHooks::p25SetRFCall(*harness.m_control, 1001U, 2001U);
        HostTestHooks::p25ClockU2U(*harness.m_control, 100U);
        REQUIRE(hostRfReports(harness).size() == 1U);
        CHECK(hostRfReports(harness).back() == AVAILABLE);
        HostTestHooks::p25ClearRFCall(*harness.m_control);
    }
}

TEST_CASE("P25 group call control keeps its requests and grants consistent while the RF thread and the main loop run at once",
    "[p25][host][roaming][group][grpcall][concurrency]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);
    harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(1U));
    acceptHomedElsewhere(harness, GroupServiceProfile());
    drainTSBKs(*harness.m_control);

    p25::GroupCallControl* groupCall = HostTestHooks::p25GroupCall(*harness.m_control);
    const uint32_t ITERATIONS = 2000U;
    const uint32_t TALKERS = 32U;

    std::atomic<bool> start(false);
    std::atomic<bool> stop(false);
    std::atomic<uint32_t> rfRounds(0U);

    // the modem RF thread, until the main loop is done: units ask for group voice on talkgroup 600, and grants look
    //  the group up
    std::thread rf([&]() {
        SGID sgid;
        while (!start.load()) {
            std::this_thread::yield();
        }

        for (uint32_t i = 0U; !stop.load(); i++) {
            groupCall->processRequest(2000U + (i % TALKERS), 600U, GROUP_HOMED_ELSEWHERE, 0x00U);
            groupCall->foreignGrant(600U, sgid);
            rfRounds++;
        }
    });

    // the main loop starts once the RF thread's first request (talker 2000) is pending, so the first grant below
    //  always finds it whatever the scheduling; how many later grants find a request depends on the scheduling, so the
    //  grants are tallied here and asserted once after the join
    start.store(true);
    while (rfRounds.load() == 0U) {
        std::this_thread::yield();
    }

    // the main loop: the FNE grants one talker and denies another, each grant is released, and the clock runs
    uint32_t granted = 0U;
    uint32_t grantsHeld = 0U;
    for (uint32_t i = 0U; i < ITERATIONS; i++) {
        if (groupCall->processGranted(2000U + (i % TALKERS), 600U, 0x00U)) {
            granted++;
            if (HostTestHooks::p25GroupCallGrantReleased(*harness.m_control, 600U)) {
                grantsHeld++;
            }

            HostTestHooks::p25ReleaseGrant(*harness.m_control, 600U);
        }

        groupCall->processDenied(2000U + ((i + TALKERS / 2U) % TALKERS), 600U, 0U);
        groupCall->clock(1U);
        drainTSBKs(*harness.m_control);
    }

    stop.store(true);
    rf.join();

    // every grant held the group for its talkgroup until it was released
    CHECK(granted > 0U);
    CHECK(grantsHeld == granted);

    // a request still waiting fails on the answer timer; nothing is left granted or waiting
    groupCall->clock(p25::GROUP_CALL_ANSWER_TIMEOUT_MS);
    CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 0U);
    SGID sgid;
    CHECK_FALSE(groupCall->foreignGrant(600U, sgid));
    CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, 600U));
}

TEST_CASE("P25 control channel host airs a group homed elsewhere on its local talkgroup only while units here hold it", "[p25][host][roaming][group][grpcall]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);
    HostTestHooks::p25ConfigureRFGrantSteering(*harness.m_control, false, true);
    harness.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
    REQUIRE(harness.m_chLookup.initializeRFCh(1U));

    SECTION("Group_Held_Here_Is_Granted_On_Its_Local_Talkgroup") {
        acceptHomedElsewhere(harness, GroupServiceProfile());
        drainTSBKs(*harness.m_control);

        // a talker of the group's system, flagged by the FNE, on $BB800.$002.$01F4: a voice channel of talkgroup 600
        harness.network()->queueVoice(networkGroupLC(0x0007D1U, GROUP_HOMED_ELSEWHERE), DUID::LDU1,
            network::NET_CTRL_DST_SUID | network::NET_CTRL_SRC_SUID);
        HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* grant = findGroupGrant(tsbks);
        REQUIRE(grant != nullptr);
        CHECK(grantGroupOf(*grant) == 600U);
        CHECK(grantSourceOf(*grant) == 0U);                                       // not registered here: source 0
        CHECK(HostTestHooks::p25IsGranted(*harness.m_control, 600U));
        SGID sgid;
        REQUIRE(HostTestHooks::p25GroupCallGrant(*harness.m_control, 600U, sgid));
        CHECK(sgid == GROUP_HOMED_ELSEWHERE);
        CHECK(networkGroupGrantCount(harness) == 0U);
    }

    SECTION("Own_Talker_Is_Aired_By_Its_Unit_Id") {
        acceptHomedElsewhere(harness, GroupServiceProfile());
        drainTSBKs(*harness.m_control);
        harness.network()->queueVoice(networkGroupLC(1001U, GROUP_HOMED_ELSEWHERE), DUID::LDU1, network::NET_CTRL_DST_SUID);
        HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* grant = findGroupGrant(tsbks);
        REQUIRE(grant != nullptr);
        CHECK(grantGroupOf(*grant) == 600U);
        CHECK(grantSourceOf(*grant) == 1001U);
    }

    SECTION("Group_No_Unit_Here_Holds_Is_Ignored") {
        // the group is mapped, but no unit holds it
        harness.network()->queueVoice(networkGroupLC(1001U, GROUP_HOMED_ELSEWHERE), DUID::LDU1, network::NET_CTRL_DST_SUID);
        HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        CHECK(findGroupGrant(drainTSBKs(*harness.m_control)) == nullptr);
        CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, 600U));

        // a group units here hold, but another one of the same system: not this group's talkgroup
        acceptHomedElsewhere(harness, GroupServiceProfile());
        drainTSBKs(*harness.m_control);
        harness.network()->queueVoice(networkGroupLC(1001U, SGID{ 0xBB800U, 0x002U, 0x0999U }), DUID::LDU1, network::NET_CTRL_DST_SUID);
        HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        CHECK(findGroupGrant(drainTSBKs(*harness.m_control)) == nullptr);
        CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, 600U));
        CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, 0x0999U));
    }
}

TEST_CASE("P25 voice channel names a permitted group homed elsewhere by its home identity", "[p25][host][roaming][group][grpcall]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(false, true, 0U, 1U, false, false, true);
    harness.network()->activateForTest();
    HostTestHooks::p25SetSiteData(*harness.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));

    // a voice channel does not negotiate roaming; a current FNE's login ACK marks it capable of home identities
    harness.network()->setMasterP25CapableForTest(true);

    auto permit = [&](uint32_t netId, uint32_t sysId, uint32_t groupId) {
        json::object req = json::object();
        uint32_t v1 = 600U;
        req["dstId"].set<uint32_t>(v1);
        uint32_t v2 = netId;
        req["roamGrpNetId"].set<uint32_t>(v2);
        uint32_t v3 = sysId;
        req["roamGrpSysId"].set<uint32_t>(v3);
        uint32_t v4 = groupId;
        req["roamGrpId"].set<uint32_t>(v4);
        return HostTestHooks::p25PermitTG(*harness.m_control, req);
    };

    SECTION("Permit_Names_The_Group_And_Voice_Crosses_The_Network_By_It") {
        REQUIRE(permit(0xBB800U, 0x002U, 0x01F4U));
        CHECK(HostTestHooks::p25PermittedGroup(*harness.m_control) == GROUP_HOMED_ELSEWHERE);

        p25::lc::LC lc;
        lc.setLCO(LCO::GROUP);
        lc.setGroup(true);
        lc.setSrcId(1001U);
        lc.setDstId(600U);
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
        CHECK(harness.network()->lastVoiceControlByte() == network::NET_CTRL_DST_SUID);
        CHECK(harness.network()->lastVoiceLC().getDstId() == 0x01F4U);
        CHECK(harness.network()->lastVoiceLC().getSrcId() == 1001U);
        CHECK(harness.network()->lastVoiceLC().getNetId() == 0xBB800U);
        CHECK(harness.network()->lastVoiceLC().getSysId() == 0x002U);

        // sent only to a master that takes home identities; an older FNE never sees it
        const std::vector<uint8_t> flagged = harness.network()->ldu1Header(harness.network()->lastVoiceLC(),
            harness.network()->lastVoiceControlByte());
        CHECK(harness.network()->masterAcceptsP25Message(flagged));
        harness.network()->setMasterP25CapableForTest(false);
        CHECK_FALSE(harness.network()->masterAcceptsP25Message(flagged));
        harness.network()->setMasterP25CapableForTest(true);

        // the group's network voice is admitted as the permitted talkgroup; a plain talkgroup 0x01F4 is not
        uint32_t wgid = 0U;
        CHECK(HostTestHooks::p25RoamingGroupHeld(*harness.m_control, GROUP_HOMED_ELSEWHERE, wgid));
        CHECK(wgid == 600U);
        CHECK_FALSE(HostTestHooks::p25RoamingGroupHeld(*harness.m_control, SGID{ 0xBB800U, 0x002U, 0x0999U }, wgid));

        // a plain permit forgets the group
        json::object plain = json::object();
        uint32_t v5 = 600U;
        plain["dstId"].set<uint32_t>(v5);
        REQUIRE(HostTestHooks::p25PermitTG(*harness.m_control, plain));
        CHECK(HostTestHooks::p25PermittedGroup(*harness.m_control).groupId == 0U);
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
        CHECK(harness.network()->lastVoiceControlByte() == 0x00U);
        CHECK(harness.network()->lastVoiceLC().getDstId() == 600U);
    }

    SECTION("Grant_Denial_From_The_FNE_Stops_The_Talker_On_RF") {
        REQUIRE(permit(0xBB800U, 0x002U, 0x01F4U));
        p25::lc::LC lc;
        lc.setLCO(LCO::GROUP);
        lc.setGroup(true);
        lc.setSrcId(1001U);
        lc.setDstId(600U);
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
        HostTestHooks::p25SetRFCall(*harness.m_control, 1001U, 600U);

        // a denial naming another talker leaves the call; one naming this talker stops it, with nothing aired on a
        //  host without control
        queueGroupFloorDenial(harness, 1002U, network::NET_CTRL_DST_SUID);
        CHECK(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_AUDIO);
        queueGroupFloorDenial(harness, 1001U, network::NET_CTRL_DST_SUID);
        CHECK(HostTestHooks::p25RFState(*harness.m_control) == RS_RF_REJECTED);
        CHECK(denyReasonOf(drainTSBKs(*harness.m_control)) == 0U);
    }

    SECTION("Malformed_Or_Own_System_Group_Refuses_The_Permit") {
        CHECK_FALSE(permit(0xBB800U, 0x001U, 0x01F4U));                             // this system
        CHECK_FALSE(permit(0x100000U, 0x002U, 0x01F4U));                            // WACN ID out of range
        CHECK_FALSE(permit(0xBB800U, 0x002U, 0U));                                  // no Group ID
        CHECK_FALSE(permit(0xBB800U, 0x002U, 0x10000U));                            // Group ID out of range

        json::object partial = json::object();
        uint32_t v6 = 600U;
        partial["dstId"].set<uint32_t>(v6);
        uint32_t v7 = 0xBB800U;
        partial["roamGrpNetId"].set<uint32_t>(v7);
        uint32_t v8 = 0x01F4U;
        partial["roamGrpId"].set<uint32_t>(v8);
        CHECK_FALSE(HostTestHooks::p25PermitTG(*harness.m_control, partial));
    }
}

TEST_CASE("P25 host without control names a mapped group homed elsewhere by its home identity", "[p25][host][roaming][group][grpcall][conventional]")
{
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    harness.network()->activateForTest();
    HostTestHooks::p25SetSiteData(*harness.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
    REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, {}, 9000000U, 9000010U, false));
    yaml::Node root;
    REQUIRE(yaml::Parse(root, std::string("roamingGroupMap:\n  - BB800.002.01F4=600\n")));
    REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], false));
    harness.network()->setMasterP25CapableForTest(true);

    p25::lc::LC lc;
    lc.setLCO(LCO::GROUP);
    lc.setGroup(true);
    lc.setSrcId(1001U);
    lc.setDstId(600U);
    HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
    CHECK(harness.network()->lastVoiceControlByte() == network::NET_CTRL_DST_SUID);
    CHECK(harness.network()->lastVoiceLC().getDstId() == 0x01F4U);
    CHECK(harness.network()->lastVoiceLC().getSysId() == 0x002U);
    const std::vector<uint8_t> flagged = harness.network()->ldu1Header(harness.network()->lastVoiceLC(),
        harness.network()->lastVoiceControlByte());
    CHECK(harness.network()->masterAcceptsP25Message(flagged));
    harness.network()->setMasterP25CapableForTest(false);
    CHECK_FALSE(harness.network()->masterAcceptsP25Message(flagged));

    // an unmapped talkgroup is this system's own, unchanged
    lc.setDstId(700U);
    HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
    CHECK(harness.network()->lastVoiceControlByte() == 0x00U);
    CHECK(harness.network()->lastVoiceLC().getDstId() == 700U);

    // the mapped group is what a grant denial from the FNE names
    uint32_t wgid = 0U;
    CHECK(HostTestHooks::p25RoamingGroupHeld(*harness.m_control, GROUP_HOMED_ELSEWHERE, wgid));
    CHECK(wgid == 600U);
}

TEST_CASE("P25 host names RF group voice of a third-system roamer on a group homed elsewhere in the talker SUID field",
    "[p25][host][roaming][group][grpcall][talker]")
{
    using namespace p25::defines;

    // site $BB800.$001 serves group $BB800.$002.$01F4 on talkgroup 600; the talker is a roamer of System $003
    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    harness.network()->activateForTest();
    HostTestHooks::p25SetSiteData(*harness.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
    REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, {}, 9000000U, 9000010U, false));
    yaml::Node root;
    REQUIRE(yaml::Parse(root, std::string("roamingGroupMap:\n  - BB800.002.01F4=600\n")));
    REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], false));
    harness.network()->setMasterP25CapableForTest(true);
    const p25::lookups::P25WuidLookup::SUID home = { 0xBB800U, 0x003U, 77U };
    const uint32_t wuid = HostTestHooks::p25WuidLookup(*harness.m_control)->allocate(home);
    REQUIRE(wuid == 9000000U);

    p25::lc::LC lc;
    lc.setLCO(LCO::GROUP);
    lc.setGroup(true);
    lc.setSrcId(wuid);
    lc.setDstId(600U);

    SECTION("Not_Sent_Without_The_Field") {
        // as before: the talker cannot be named, so its voice is not sent
        const uint32_t before = harness.network()->voiceWriteCount();
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
        CHECK(harness.network()->voiceWriteCount() == before);
        CHECK(harness.network()->talkerWriteCount() == 0U);
    }

    SECTION("Sent_With_The_Field") {
        harness.network()->setMasterP25TalkerSuidForTest(true);
        const uint32_t before = harness.network()->voiceWriteCount();
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
        CHECK(harness.network()->voiceWriteCount() == before);
        REQUIRE(harness.network()->talkerWriteCount() == 1U);
        CHECK(harness.network()->lastTalkerDuid() == DUID::LDU1);

        // the header names the group by its home identity with source 0 unflagged; the field names the talker
        CHECK(harness.network()->lastVoiceControlByte() == network::NET_CTRL_DST_SUID);
        CHECK(harness.network()->lastVoiceLC().getSrcId() == 0U);
        CHECK(harness.network()->lastVoiceLC().getDstId() == 0x01F4U);
        CHECK(harness.network()->lastVoiceLC().getNetId() == 0xBB800U);
        CHECK(harness.network()->lastVoiceLC().getSysId() == 0x002U);
        CHECK(harness.network()->lastTalker() == network::roaming::SUID{ 0xBB800U, 0x003U, 77U });

        // a roamer of the group's own system, and an own unit, keep the header naming
        const p25::lookups::P25WuidLookup::SUID groupHome = { 0xBB800U, 0x002U, 88U };
        lc.setSrcId(HostTestHooks::p25WuidLookup(*harness.m_control)->allocate(groupHome));
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
        CHECK(harness.network()->talkerWriteCount() == 1U);
        CHECK(harness.network()->voiceWriteCount() == before + 1U);
        CHECK(harness.network()->lastVoiceControlByte() == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
        CHECK(harness.network()->lastVoiceLC().getSrcId() == 88U);

        lc.setSrcId(1001U);
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
        CHECK(harness.network()->talkerWriteCount() == 1U);
        CHECK(harness.network()->voiceWriteCount() == before + 2U);
        CHECK(harness.network()->lastVoiceControlByte() == network::NET_CTRL_DST_SUID);
        CHECK(harness.network()->lastVoiceLC().getSrcId() == 1001U);
    }

    SECTION("Unit_To_Unit_Unaffected") {
        // the field never names a party of unit-to-unit voice
        harness.network()->setMasterP25TalkerSuidForTest(true);
        p25::lc::LC u2u;
        u2u.setLCO(LCO::PRIVATE);
        u2u.setGroup(false);
        u2u.setSrcId(wuid);
        u2u.setDstId(1001U);
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, u2u);
        CHECK(harness.network()->talkerWriteCount() == 0U);
    }
}

// ---------------------------------------------------------------------------
//  Supplementary Data Between Systems
// ---------------------------------------------------------------------------

/** @brief Identity of the site the supplementary data tests run on ($BB800.$001, RFSS 1). */
static const network::roaming::RfssIdentity SD_SITE = { 0xBB800U, 0x001U, 1U };

/**
 * @brief Decodes every captured supplementary data write of a sub-function.
 * @param harness Harness.
 * @param subFunc ROAMING sub-function.
 * @returns std::vector<network::roaming::SuppDataMessage> Decoded messages, in write order.
 */
static std::vector<network::roaming::SuppDataMessage> sdWrites(P25HostHarness& harness, uint8_t subFunc)
{
    std::vector<network::roaming::SuppDataMessage> msgs;
    for (const auto& write : harness.network()->roamingWrites()) {
        if (write.subFunc != subFunc) {
            continue;
        }

        network::roaming::SuppDataMessage msg;
        REQUIRE(network::roaming::P25RoamingSuppData::decode(subFunc, write.data.data(), (uint32_t)write.data.size(), msg) ==
            network::roaming::RoamDecode::OK);
        msgs.push_back(msg);
    }

    return msgs;
}

/**
 * @brief Decodes the last captured supplementary data write of a sub-function (REQUIREs one exists).
 * @param harness Harness.
 * @param subFunc ROAMING sub-function.
 * @returns network::roaming::SuppDataMessage Decoded message.
 */
static network::roaming::SuppDataMessage lastSdWrite(P25HostHarness& harness, uint8_t subFunc)
{
    const std::vector<network::roaming::SuppDataMessage> msgs = sdWrites(harness, subFunc);
    REQUIRE_FALSE(msgs.empty());
    return msgs.back();
}

/**
 * @brief Delivers a supplementary data message to the host as if received from its FNE.
 * @param harness Harness.
 * @param msg Message.
 */
static void injectSd(P25HostHarness& harness, const network::roaming::SuppDataMessage& msg)
{
    uint8_t buffer[network::roaming::MSG_ROAM_SD_MAX_LEN];
    const uint32_t length = network::roaming::P25RoamingSuppData::encode(msg, buffer, sizeof(buffer));
    REQUIRE(length > 0U);
    harness.network()->injectRoamingForTest(msg.subFunc, std::vector<uint8_t>(buffer, buffer + length));
}

/**
 * @brief Answers a request the host sent with the FNE's SD_RSP, echoing the request.
 * @param harness Harness.
 * @param req Request the host sent.
 * @param result Result code.
 */
static void answerSd(P25HostHarness& harness, const network::roaming::SuppDataMessage& req, uint8_t result)
{
    network::roaming::SuppDataMessage rsp = req;
    rsp.subFunc = network::NET_SUBFUNC::ROAM_SD_RSP;
    rsp.result = result;
    rsp.paramLen = 0U;
    injectSd(harness, rsp);
}

/**
 * @brief Builds an SD_REQ from the FNE asking this host for the destination serving role.
 * @param function Function.
 * @param source Source SUID.
 * @param dest Destination unit SUID.
 * @param txnId Transaction ID.
 * @returns network::roaming::SuppDataMessage Request.
 */
static network::roaming::SuppDataMessage sdDelivery(uint8_t function, const network::roaming::SUID& source,
    const network::roaming::SUID& dest, uint32_t txnId = 0x00C0FFEEU)
{
    network::roaming::SuppDataMessage msg;
    msg.subFunc = network::NET_SUBFUNC::ROAM_SD_REQ;
    msg.txnId = txnId;
    msg.tagSeq = 0x00000777U;
    msg.tagRfss = { 0xBB800U, 0x002U, 1U };
    msg.source = source;
    msg.groupDest = false;
    msg.destUnit = dest;
    msg.function = function;
    msg.targetRole = network::roaming::SuppDataRole::CALLED_SERVING;
    return msg;
}

/**
 * @brief Builds an independently encoded unit-addressed supplementary data ISP TSBK (CALL_ALRT_REQ, MSG_UPDT_REQ,
 *  STS_UPDT_REQ, RAD_MON_REQ or STS_Q_RSP; TIA-102.AABC-D 6.1): octets 2-3 value, 4-6 Target Address, 7-9 Source
 *  Address.
 * @param opcode Opcode.
 * @param srcId Source Address.
 * @param dstId Target Address.
 * @param value Message, status or TX multiplier value.
 * @param raw The buffer to store the constructed TSBK.
 */
static void buildUnitSdRequest(uint8_t opcode, uint32_t srcId, uint32_t dstId, uint16_t value, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | opcode;
    raw[1U] = p25::defines::MFG_STANDARD;
    SET_UINT16(value, raw, 2U);
    SET_UINT24(dstId, raw, 4U);
    SET_UINT24(srcId, raw, 7U);
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/**
 * @brief Builds an independently encoded EXT_FNCT_RSP ISP TSBK (TIA-102.AABC-D 6.1.7): octets 2-3 Extended
 *  Function, 4-6 Argument, 7-9 Source Address (the responding unit).
 * @param function Extended function acknowledgement.
 * @param argument Argument.
 * @param responderId Responding unit.
 * @param raw The buffer to store the constructed TSBK.
 */
static void buildExtFunctionResponse(uint16_t function, uint32_t argument, uint32_t responderId, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_EXT_FNCT;
    raw[1U] = p25::defines::MFG_STANDARD;
    SET_UINT16(function, raw, 2U);
    SET_UINT24(argument, raw, 4U);
    SET_UINT24(responderId, raw, 7U);
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/**
 * @brief Builds an independently encoded ACK_RSP_U ISP TSBK (TIA-102.AABC-D 6.1.1): octet 2 AIV and Service Type,
 *  octets 4-6 Target Address (the unit acknowledged), 7-9 Source Address (the acknowledging unit).
 * @param senderId Acknowledging unit.
 * @param targetId Unit acknowledged.
 * @param service Service type acknowledged.
 * @param raw The buffer to store the constructed TSBK.
 */
static void buildAckResponseUnit(uint32_t senderId, uint32_t targetId, uint8_t service, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_ACK_RSP;
    raw[1U] = p25::defines::MFG_STANDARD;
    raw[2U] = 0x80U | (service & 0x3FU);
    SET_UINT24(targetId, raw, 4U);
    SET_UINT24(senderId, raw, 7U);
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/**
 * @brief Builds an inbound CALL_ALRT_REQ AMBT from hand-written header octets 8 - 9 and data block octets 0 - 7.
 * @param srcId Source Address (header LLID).
 * @param octet8 Header octet 8.
 * @param octet9 Header octet 9.
 * @param data Data block octets 0 - 7.
 * @returns std::unique_ptr<p25::lc::AMBT> Decoded AMBT.
 */
static std::unique_ptr<p25::lc::AMBT> buildCallAlertAMBT(uint32_t srcId, uint8_t octet8, uint8_t octet9, const uint8_t (&data)[8U])
{
    p25::data::DataHeader header;
    header.setFormat(p25::defines::PDUFormatType::AMBT);
    header.setSAP(p25::defines::PDUSAP::TRUNK_CTRL);
    header.setMFId(p25::defines::MFG_STANDARD);
    header.setOutbound(false);
    header.setLLId(srcId);
    header.setBlocksToFollow(1U);
    header.setAMBTOpcode(p25::defines::TSBKO::IOSP_CALL_ALRT);
    header.setAMBTField8(octet8);
    header.setAMBTField9(octet9);

    uint8_t raw[p25::defines::P25_PDU_UNCONFIRMED_LENGTH_BYTES] = { 0U };
    ::memcpy(raw, data, sizeof(data));

    p25::data::DataBlock blocks[1U];
    blocks[0U].setFormat(header);
    blocks[0U].setData(raw);

    std::unique_ptr<p25::lc::AMBT> ambt = p25::lc::tsbk::TSBKFactory::createAMBT(header, blocks);
    REQUIRE(ambt != nullptr);
    return ambt;
}

/**
 * @brief Builds an inbound single block AMBT from hand-written header octets 8 - 9 and data block octets 0 - 7.
 * @param opcode Alternate trunking opcode.
 * @param llId Header Logical Link ID.
 * @param octet8 Header octet 8.
 * @param octet9 Header octet 9.
 * @param data Data block octets 0 - 7.
 * @returns std::unique_ptr<p25::lc::AMBT> Decoded AMBT.
 */
static std::unique_ptr<p25::lc::AMBT> buildInboundAMBT(uint8_t opcode, uint32_t llId, uint8_t octet8, uint8_t octet9, const uint8_t (&data)[8U])
{
    p25::data::DataHeader header;
    header.setFormat(p25::defines::PDUFormatType::AMBT);
    header.setSAP(p25::defines::PDUSAP::TRUNK_CTRL);
    header.setMFId(p25::defines::MFG_STANDARD);
    header.setOutbound(false);
    header.setLLId(llId);
    header.setBlocksToFollow(1U);
    header.setAMBTOpcode(opcode);
    header.setAMBTField8(octet8);
    header.setAMBTField9(octet9);

    uint8_t raw[p25::defines::P25_PDU_UNCONFIRMED_LENGTH_BYTES] = { 0U };
    ::memcpy(raw, data, sizeof(data));

    p25::data::DataBlock blocks[1U];
    blocks[0U].setFormat(header);
    blocks[0U].setData(raw);

    std::unique_ptr<p25::lc::AMBT> ambt = p25::lc::tsbk::TSBKFactory::createAMBT(header, blocks);
    REQUIRE(ambt != nullptr);
    return ambt;
}

/**
 * @brief Prepares a control channel host with roaming negotiated, own unit 1001 registered, and a roamer of System
 *  $002 (Unit ID 2001) registered through its home as WUID 9000000.
 * @param harness Harness.
 */
static void prepareSuppData(P25HostHarness& harness)
{
    prepareMobility(harness);
    harness.network()->setMasterP25CapableForTest(true);
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
    REQUIRE(registerRoamerOf(harness, 0x002U, 2001U) == 9000000U);
    drainTSBKs(*harness.m_control);
}

TEST_CASE("P25 supplementary data from a roamer is sent to the FNE, acknowledged as pending, and answered on air", "[p25][host][roaming][sd]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    struct Service {
        uint8_t lco;
        uint16_t value;
        uint8_t function;
        uint8_t paramLen;
        uint8_t p0;
        uint8_t p1;
    };
    const Service services[] = {
        { TSBKO::IOSP_CALL_ALRT, 0x0000U, SuppDataFunction::CALL_ALERT, 0U, 0x00U, 0x00U },
        { TSBKO::IOSP_MSG_UPDT, 0x1234U, SuppDataFunction::SHORT_MESSAGE, 2U, 0x12U, 0x34U },
        { TSBKO::IOSP_STS_UPDT, 0xA55AU, SuppDataFunction::STATUS_UPDATE, 2U, 0xA5U, 0x5AU },
        { TSBKO::IOSP_RAD_MON, 0x0002U, SuppDataFunction::RADIO_UNIT_MONITOR, 1U, 0x02U, 0x00U },
    };

    for (const Service& svc : services) {
        DYNAMIC_SECTION("lco_" << (uint32_t)svc.lco) {
            const TSBKSiteDataGuard siteDataGuard;
            P25HostHarness harness(true, true, 0U, 1U, false, false, true);
            prepareSuppData(harness);
            const uint32_t tsduBefore = harness.network()->tsduWriteCount();

            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            buildUnitSdRequest(svc.lco, 9000000U, 1001U, svc.value, raw);
            REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));

            // SD_REQ: calling serving role, the roamer's home identity, the own unit's identity, this site's tag
            const SuppDataMessage req = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
            CHECK(req.targetRole == SuppDataRole::CALLING_SERVING);
            CHECK(req.function == svc.function);
            CHECK(req.source == SUID{ 0xBB800U, 0x002U, 2001U });
            CHECK_FALSE(req.groupDest);
            CHECK(req.destUnit == SUID{ 0xBB800U, 0x001U, 1001U });
            CHECK(req.tagRfss == SD_SITE);
            CHECK(req.txnId != 0U);
            REQUIRE(req.paramLen == svc.paramLen);
            if (svc.paramLen > 0U) {
                CHECK(req.params[0U] == svc.p0);
            }
            if (svc.paramLen > 1U) {
                CHECK(req.params[1U] == svc.p1);
            }

            // ACK_RSP_FNE sourced by the FNE: the request is pending; the requester is the only SU named and is away
            //  from its home, so AIV 1, EX 1 with its home WACN ID and System ID (octets 3-6) and Target ID (7-9)
            std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
            const std::vector<uint8_t>* ack = findTSBK(tsbks, TSBKO::IOSP_ACK_RSP);
            REQUIRE(ack != nullptr);
            CHECK(((*ack)[2U] & 0xC0U) == 0xC0U);
            CHECK(((*ack)[2U] & 0x3FU) == svc.lco);
            CHECK(getUint24(ack->data(), 3U) == 0xBB8000U); // WACN ID $BB800, System ID $002
            CHECK((*ack)[6U] == 0x02U);
            CHECK(getUint24(ack->data(), 7U) == 2001U);
            CHECK(findTSBK(tsbks, TSBKO::OSP_DENY_RSP) == nullptr);
            CHECK(HostTestHooks::p25SuppDataRequestCount(*harness.m_control) == 1U);

            // the request never reaches the network as a trunking block naming the WUID
            CHECK(harness.network()->tsduWriteCount() == tsduBefore);

            // the target accepted: the roaming requester is away from its home, so the extended ACK_RSP_FNE names
            //  the requester (target) and the own unit (source) by their full identities
            answerSd(harness, req, SuppDataResult::SUCCESS);
            std::vector<AiredAMBT> ambts;
            drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
            CHECK(findTSBK(tsbks, TSBKO::IOSP_ACK_RSP) == nullptr);
            const AiredAMBT* ext = findAMBT(ambts, TSBKO::IOSP_ACK_RSP);
            REQUIRE(ext != nullptr);
            REQUIRE(ext->data.size() >= 20U);
            CHECK(ext->header.getOutbound());
            CHECK(ext->header.getBlocksToFollow() == 2U);
            CHECK(ext->header.getLLId() == 9000000U);
            CHECK(ext->header.getAMBTField8() == 0xBBU);                    // source WACN $BB800
            CHECK(ext->header.getAMBTField9() == 0x80U);
            CHECK(ext->data[0U] == 0x00U);                                  // source System $001
            CHECK(ext->data[1U] == 0x01U);
            CHECK(getUint24(ext->data.data(), 2U) == 1001U);                // Source ID
            CHECK((ext->data[9U] & 0x3FU) == svc.lco);                      // Service Type
            CHECK(getUint24(ext->data.data(), 10U) == 1001U);               // Source Address
            CHECK(ext->data[13U] == 0xBBU);                                 // target WACN $BB800, System $002
            CHECK(ext->data[14U] == 0x80U);
            CHECK(ext->data[15U] == 0x00U);
            CHECK(ext->data[16U] == 0x02U);
            CHECK(getUint24(ext->data.data(), 17U) == 2001U);               // Target ID
            CHECK(HostTestHooks::p25SuppDataRequestCount(*harness.m_control) == 0U);
        }
    }
}

TEST_CASE("P25 supplementary data result codes from the FNE are aired as the mapped deny reason", "[p25][host][roaming][sd]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const std::pair<uint8_t, uint8_t> table[] = {
        { SuppDataResult::SDE_CALLING_NR, ReasonCode::DENY_REQ_UNIT_NOT_REG_HOME },
        { SuppDataResult::SDE_CALLING_UNKNOWN, ReasonCode::DENY_REQ_UNIT_NOT_VALID },
        { SuppDataResult::SDE_CALLING_INHIBITED, ReasonCode::DENY_REQ_UNIT_NOT_VALID },
        { SuppDataResult::SDE_CALLING_NOT_AUTH, ReasonCode::DENY_REQ_UNIT_NOT_AUTH },
        { SuppDataResult::SDE_CALLED_NR, ReasonCode::DENY_TGT_UNIT_NOT_REG_HOME },
        { SuppDataResult::SDE_CALLED_UNKNOWN, ReasonCode::DENY_TGT_UNIT_NOT_VALID },
        { SuppDataResult::SDE_OBSOLETE_CALLED_UNKNOWN, ReasonCode::DENY_TGT_UNIT_NOT_VALID },
        { SuppDataResult::SDE_CALLED_INHIBITED, ReasonCode::DENY_TGT_UNIT_NOT_VALID },
        { SuppDataResult::SDE_CALLED_NOT_AUTH, ReasonCode::DENY_TGT_UNIT_NOT_AUTH },
        { SuppDataResult::SDE_HOME_RFSS_UNKNOWN, ReasonCode::DENY_TGT_HOME_UNKNOWN },
        { SuppDataResult::SDE_GROUP_UNKNOWN, ReasonCode::DENY_TGT_GROUP_NOT_VALID },
        { SuppDataResult::SDE_OBSOLETE_GROUP_UNKNOWN, ReasonCode::DENY_TGT_GROUP_NOT_VALID },
        { SuppDataResult::SDE_NULL_TARGET, ReasonCode::DENY_TGT_GROUP_NOT_VALID },
        { SuppDataResult::SDE_SU_NR_AT_SERVING, ReasonCode::DENY_TGT_UNIT_UNAVAILABLE },
        { SuppDataResult::SDE_UNSUCCESSFUL_FWD, ReasonCode::DENY_TGT_UNIT_UNAVAILABLE },
        { SuppDataResult::SDE_RESPONSE_TIMEOUT, ReasonCode::DENY_CALL_TIMEOUT },
        { SuppDataResult::SDE_TRANSPORT_FAILURE, ReasonCode::DENY_NO_NET_RSRC_AVAIL },
        { SuppDataResult::SDE_DOWNSTREAM_TIMEOUT, ReasonCode::DENY_NO_NET_RSRC_AVAIL },
        { SuppDataResult::SDE_REQUEST_UNKNOWN, ReasonCode::DENY_SYS_UNSUPPORTED_SVC },
        { SuppDataResult::SDE_OBSOLETE_UNKNOWN_ROLE, ReasonCode::DENY_SYS_UNSUPPORTED_SVC },
    };

    for (const auto& entry : table) {
        DYNAMIC_SECTION("result_" << (uint32_t)entry.first) {
            const TSBKSiteDataGuard siteDataGuard;
            P25HostHarness harness(true, true, 0U, 1U, false, false, true);
            prepareSuppData(harness);

            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            buildCallAlertRequest(9000000U, 1001U, raw);
            REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
            const SuppDataMessage req = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
            drainTSBKs(*harness.m_control);

            answerSd(harness, req, entry.first);
            std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
            const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
            REQUIRE(deny != nullptr);
            // DENY_RSP: octet 2 service type, octet 3 reason, octets 7-9 the requester
            CHECK(((*deny)[2U] & 0x3FU) == TSBKO::IOSP_CALL_ALRT);
            CHECK((*deny)[3U] == entry.second);
            CHECK(getUint24(deny->data(), 7U) == 9000000U);
            CHECK(findTSBK(tsbks, TSBKO::IOSP_ACK_RSP) == nullptr);
            CHECK(HostTestHooks::p25SuppDataRequestCount(*harness.m_control) == 0U);
        }
    }
}

TEST_CASE("P25 supplementary data request fails on air when the FNE does not answer or rejects it", "[p25][host][roaming][sd]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);

    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    buildCallAlertRequest(9000000U, 1001U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    const SuppDataMessage req = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
    drainTSBKs(*harness.m_control);

    SECTION("Repeat_While_Pending_Acknowledged_Not_Resent") {
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_ACK_RSP) != nullptr);
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
    }

    SECTION("No_Response_Times_Out") {
        // the FNE always answers within its end-to-end timer; the host's own guard is longer
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_SD_END2END_TIMEOUT_MS);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::OSP_DENY_RSP) == nullptr);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1500U);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
        REQUIRE(deny != nullptr);
        CHECK((*deny)[3U] == ReasonCode::DENY_NO_NET_RSRC_AVAIL);
        CHECK(HostTestHooks::p25SuppDataRequestCount(*harness.m_control) == 0U);

        // a late answer is dropped
        answerSd(harness, req, SuppDataResult::SUCCESS);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::IOSP_ACK_RSP) == nullptr);
    }

    SECTION("General_Response_Rejecting_The_Request") {
        RoamingMessage gen;
        gen.subFunc = network::NET_SUBFUNC::ROAM_GEN_RSP;
        gen.txnId = req.txnId;
        gen.rejectedSubFunc = network::NET_SUBFUNC::ROAM_SD_REQ;
        gen.result = RoamResult::GEN_PROC_UNSUPPORTED;
        injectRoaming(harness, gen);
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
        REQUIRE(deny != nullptr);
        CHECK((*deny)[3U] == ReasonCode::DENY_SYS_UNSUPPORTED_SVC);
        CHECK(HostTestHooks::p25SuppDataRequestCount(*harness.m_control) == 0U);
    }

    SECTION("Response_With_Another_Tag_Dropped") {
        SuppDataMessage wrong = req;
        wrong.tagSeq = req.tagSeq + 1U;
        answerSd(harness, wrong, SuppDataResult::SUCCESS);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::IOSP_ACK_RSP) == nullptr);
        CHECK(HostTestHooks::p25SuppDataRequestCount(*harness.m_control) == 1U);
    }
}

TEST_CASE("P25 supplementary data with another system is denied on air when roaming is not negotiated", "[p25][host][roaming][sd][compat]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);
    harness.network()->deactivateRoamingForTest();
    const uint32_t tsduBefore = harness.network()->tsduWriteCount();
    const size_t writesBefore = harness.network()->roamingWrites().size();

    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    uint32_t requester = 0U;
    SECTION("Call_Alert_From_A_Roamer") {
        buildCallAlertRequest(9000000U, 1001U, raw);
        requester = 9000000U;
    }
    SECTION("Call_Alert_To_A_Roamer") {
        buildCallAlertRequest(1001U, 9000000U, raw);
        requester = 1001U;
    }
    SECTION("Emergency_Alarm_From_A_Roamer") {
        buildEmergencyAlarmRequest(9000000U, 2001U, 0x00U, 0x00U, raw);
        requester = 9000000U;
    }

    HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
    std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
    const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
    REQUIRE(deny != nullptr);
    CHECK((*deny)[3U] == ReasonCode::DENY_SYS_UNSUPPORTED_SVC);
    CHECK(getUint24(deny->data(), 7U) == requester);
    CHECK(findTSBK(tsbks, TSBKO::IOSP_ACK_RSP) == nullptr);
    CHECK(harness.network()->roamingWrites().size() == writesBefore);
    CHECK(harness.network()->tsduWriteCount() == tsduBefore);

    // the link itself refuses the ROAMING function without negotiation (BaseNetwork::writeMaster)
    SuppDataMessage msg = sdDelivery(SuppDataFunction::CALL_ALERT, SUID{ 0xBB800U, 0x002U, 2001U }, SUID{ 0xBB800U, 0x001U, 1001U });
    msg.targetRole = SuppDataRole::CALLING_SERVING;
    uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
    const uint32_t length = P25RoamingSuppData::encode(msg, buffer, sizeof(buffer));
    REQUIRE(length > 0U);
    const std::vector<uint8_t> encoded(buffer, buffer + length);
    CHECK_FALSE(harness.network()->masterAcceptsRoamingMessage(network::NET_SUBFUNC::ROAM_SD_REQ, encoded));
    harness.network()->activateRoamingForTest(0xBB800U, 0x001U);
    CHECK(harness.network()->masterAcceptsRoamingMessage(network::NET_SUBFUNC::ROAM_SD_REQ, encoded));
}

TEST_CASE("P25 supplementary data from a roamer is checked against its home registration and profile", "[p25][host][roaming][sd]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    uint8_t expected = 0U;

    SECTION("Admitted_Without_Its_Home_Answer") {
        // admitted with REG_FAIL when no home could be reached: its home holds no registration (SDE_CALLING_NR)
        prepareMobility(harness, true);
        REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
        buildUnitRegRequest(0xBB800U, 0x002U, 2001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        HostTestHooks::p25ClockU2U(*harness.m_control, 5000U);
        drainTSBKs(*harness.m_control);
        REQUIRE(HostTestHooks::p25IsUnitReg(*harness.m_control, 9000000U));
        expected = ReasonCode::DENY_REQ_UNIT_NOT_REG_HOME;
    }

    SECTION("Emergency_Only_Access") {
        prepareMobility(harness);
        REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
        buildUnitRegRequest(0xBB800U, 0x002U, 2001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        const RoamingMessage reg = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_SERVING_REG);
        RoamingMessage rsp;
        rsp.subFunc = network::NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        rsp.txnId = reg.txnId;
        rsp.suid = reg.suid;
        rsp.result = RoamResult::SUCCESS;
        rsp.expires = ROAM_DEFAULT_EXPIRES;
        rsp.access = RoamAccess::EMERGENCY_ONLY;
        injectRoaming(harness, rsp);
        drainTSBKs(*harness.m_control);
        REQUIRE(HostTestHooks::p25IsUnitReg(*harness.m_control, 9000000U));
        expected = ReasonCode::DENY_REQ_UNIT_NOT_AUTH;
    }

    const size_t writesBefore = sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_REQ).size();
    buildCallAlertRequest(9000000U, 1001U, raw);
    HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
    std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
    const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
    REQUIRE(deny != nullptr);
    CHECK((*deny)[3U] == expected);
    CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_REQ).size() == writesBefore);
}

TEST_CASE("P25 supplementary data between own units keeps the local path", "[p25][host][roaming][sd]")
{
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1002U) == 1002U);
    drainTSBKs(*harness.m_control);
    const uint32_t tsduBefore = harness.network()->tsduWriteCount();

    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    buildCallAlertRequest(1001U, 1002U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
    const std::vector<uint8_t>* osp = findTSBK(tsbks, TSBKO::IOSP_CALL_ALRT);
    REQUIRE(osp != nullptr);
    CHECK(getUint24(osp->data(), 4U) == 1002U);
    CHECK(getUint24(osp->data(), 7U) == 1001U);

    CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_REQ).empty());
    CHECK(HostTestHooks::p25SuppDataRequestCount(*harness.m_control) == 0U);
    CHECK(harness.network()->tsduWriteCount() == tsduBefore + 1U);
}

TEST_CASE("P25 supplementary data to a unit of another system names it by its full identity", "[p25][host][roaming][sd]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);

    // an own unit alerts Unit ID 3003 ($000BBB) of WACN $BB800 System $5A3, which has no address at this site.
    //  Extended call alert request: header octets 8 - 9 the WACN ID b19 - b4 ($BB80); data octet 0
    //  the WACN ID b3 - b0 ($0) and the System ID b11 - b8 ($5); data octet 1 the System ID b7 - b0 ($A3); data
    //  octets 2 - 4 the Target ID; octets 5 - 7 reserved
    const uint8_t data[8U] = { 0x05U, 0xA3U, 0x00U, 0x0BU, 0xBBU, 0x00U, 0x00U, 0x00U };
    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildCallAlertAMBT(1001U, 0xBBU, 0x80U, data)));
    const SuppDataMessage req = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
    CHECK(req.source == SUID{ 0xBB800U, 0x001U, 1001U });
    CHECK(req.destUnit == SUID{ 0xBB800U, 0x5A3U, 3003U });
    CHECK(req.function == SuppDataFunction::CALL_ALERT);
    std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
    REQUIRE(findTSBK(tsbks, TSBKO::IOSP_ACK_RSP) != nullptr);

    // the extended ACK_RSP_FNE names the requester (target) and the called unit (source, "No unit" as its address
    //  here) by their full identities
    answerSd(harness, req, SuppDataResult::SUCCESS);
    std::vector<AiredAMBT> ambts;
    drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
    CHECK(findTSBK(tsbks, TSBKO::IOSP_ACK_RSP) == nullptr);
    const AiredAMBT* ack = findAMBT(ambts, TSBKO::IOSP_ACK_RSP);
    REQUIRE(ack != nullptr);
    checkExtendedOSP(*ack, 1001U, 0xBB800U, 0x5A3U, 3003U, 0U, 0xBB800U, 0x001U, 1001U);
    CHECK((ack->data[9U] & 0x3FU) == TSBKO::IOSP_CALL_ALRT);
}

TEST_CASE("P25 supplementary data delivered from the FNE is aired to the unit and answered on its acknowledgement", "[p25][host][roaming][sd]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);
    const SUID own = { 0xBB800U, 0x001U, 1001U };
    const SUID roamer = { 0xBB800U, 0x002U, 2001U };
    const SUID foreign = { 0xBB800U, 0x003U, 3003U };
    uint8_t raw[P25_TSBK_LENGTH_BYTES];

    SECTION("Call_Alert_From_A_Roamer_Here_To_An_Own_Unit") {
        // the source's home is not the destination's: the extended CALL_ALRT names both by their full identities
        injectSd(harness, sdDelivery(SuppDataFunction::CALL_ALERT, roamer, own));
        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<AiredAMBT> ambts;
        drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_CALL_ALRT) == nullptr);
        const AiredAMBT* osp = findAMBT(ambts, TSBKO::IOSP_CALL_ALRT);
        REQUIRE(osp != nullptr);
        checkExtendedOSP(*osp, 1001U, 0xBB800U, 0x002U, 2001U, 9000000U, 0xBB800U, 0x001U, 1001U);
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).empty());

        // ACK_RSP_U from the unit: SD_RSP SUCCESS echoing the request
        buildAckResponseUnit(1001U, 9000000U, TSBKO::IOSP_CALL_ALRT, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        const SuppDataMessage rsp = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(rsp.result == SuppDataResult::SUCCESS);
        CHECK(rsp.txnId == 0x00C0FFEEU);
        CHECK(rsp.tagSeq == 0x00000777U);
        CHECK(rsp.function == SuppDataFunction::CALL_ALERT);
        CHECK(rsp.source == roamer);
        CHECK(rsp.destUnit == own);
        CHECK(rsp.paramLen == 0U);

        // a repeated request is answered again without airing anything
        injectSd(harness, sdDelivery(SuppDataFunction::CALL_ALERT, roamer, own));
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).size() == 2U);
        CHECK_FALSE(airedAMBT(*harness.m_control, TSBKO::IOSP_CALL_ALRT));

        // the record lingers, then goes: the same request is then delivered anew
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_SD_LINGER_MS);
        injectSd(harness, sdDelivery(SuppDataFunction::CALL_ALERT, roamer, own));
        CHECK(airedAMBT(*harness.m_control, TSBKO::IOSP_CALL_ALRT));
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).size() == 2U);
    }

    SECTION("Short_Message_From_An_Own_Unit_To_A_Roamer_Here") {
        SuppDataMessage msg = sdDelivery(SuppDataFunction::SHORT_MESSAGE, SUID{ 0xBB800U, 0x001U, 1002U }, roamer);
        msg.paramLen = 2U;
        msg.params[0U] = 0xBEU;
        msg.params[1U] = 0x01U;
        injectSd(harness, msg);
        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<AiredAMBT> ambts;
        drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_MSG_UPDT) == nullptr);
        const AiredAMBT* osp = findAMBT(ambts, TSBKO::IOSP_MSG_UPDT);
        REQUIRE(osp != nullptr);
        checkExtendedOSP(*osp, 9000000U, 0xBB800U, 0x001U, 1002U, 1002U, 0xBB800U, 0x002U, 2001U);
        CHECK(osp->data[5U] == 0xBEU);                                      // Message
        CHECK(osp->data[6U] == 0x01U);

        // the roamer answers with the extended ACK_RSP_U naming the source by its full identity: header LLID the
        //  responder, octet 8 the service type, octet 9 the target WACN ID b19 - b12; data octets 0 - 2 the rest of
        //  the WACN ID and the System ID, 3 - 5 the Target ID
        const uint8_t ack[8U] = { 0x80U, 0x00U, 0x01U, 0x00U, 0x03U, 0xEAU, 0x00U, 0x00U };
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control,
            buildInboundAMBT(TSBKO::IOSP_ACK_RSP, 9000000U, TSBKO::IOSP_MSG_UPDT, 0xBBU, ack)));
        CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
    }

    SECTION("Extended_Acknowledgement_Naming_Another_Source_Is_Not_Matched") {
        SuppDataMessage msg = sdDelivery(SuppDataFunction::STATUS_UPDATE, SUID{ 0xBB800U, 0x001U, 1002U }, roamer);
        msg.paramLen = 2U;
        msg.params[0U] = 0x12U;
        msg.params[1U] = 0x34U;
        injectSd(harness, msg);
        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<AiredAMBT> ambts;
        drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
        const AiredAMBT* osp = findAMBT(ambts, TSBKO::IOSP_STS_UPDT);
        REQUIRE(osp != nullptr);
        checkExtendedOSP(*osp, 9000000U, 0xBB800U, 0x001U, 1002U, 1002U, 0xBB800U, 0x002U, 2001U);
        CHECK(osp->data[5U] == 0x12U);                                      // Status
        CHECK(osp->data[6U] == 0x34U);

        // an extended ACK_RSP_U naming Unit ID 1003 is not this delivery's acknowledgement, and it is not forwarded
        const uint32_t tsduBefore = harness.network()->tsduWriteCount();
        const uint8_t other[8U] = { 0x80U, 0x00U, 0x01U, 0x00U, 0x03U, 0xEBU, 0x00U, 0x00U };
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control,
            buildInboundAMBT(TSBKO::IOSP_ACK_RSP, 9000000U, TSBKO::IOSP_STS_UPDT, 0xBBU, other)));
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).empty());
        CHECK(harness.network()->tsduWriteCount() == tsduBefore);

        const uint8_t ack[8U] = { 0x80U, 0x00U, 0x01U, 0x00U, 0x03U, 0xEAU, 0x00U, 0x00U };
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control,
            buildInboundAMBT(TSBKO::IOSP_ACK_RSP, 9000000U, TSBKO::IOSP_STS_UPDT, 0xBBU, ack)));
        CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
    }

    SECTION("Status_Query_Answered_With_The_Unit_Status") {
        injectSd(harness, sdDelivery(SuppDataFunction::STATUS_QUERY, roamer, own));
        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<AiredAMBT> ambts;
        drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
        CHECK(findTSBK(tsbks, TSBKO::OSP_STS_Q) == nullptr);
        const AiredAMBT* osp = findAMBT(ambts, TSBKO::OSP_STS_Q);
        REQUIRE(osp != nullptr);
        checkExtendedOSP(*osp, 1001U, 0xBB800U, 0x002U, 2001U, 9000000U, 0xBB800U, 0x001U, 1001U);

        // STS_Q_RSP: octets 2-3 user and unit status, 4-6 target, 7-9 the responding unit
        buildUnitSdRequest(TSBKO::ISP_STS_Q_RSP, 1001U, 9000000U, 0x4321U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        const SuppDataMessage rsp = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(rsp.result == SuppDataResult::SUCCESS);
        REQUIRE(rsp.paramLen == 2U);
        CHECK(rsp.params[0U] == 0x43U);
        CHECK(rsp.params[1U] == 0x21U);
    }

    SECTION("Extended_Status_Query_Response_Answers_The_Query") {
        injectSd(harness, sdDelivery(SuppDataFunction::STATUS_QUERY, roamer, own));
        REQUIRE(airedAMBT(*harness.m_control, TSBKO::OSP_STS_Q));

        // extended STS_Q_RSP: header LLID the responding unit, octets 8 - 9 the user and unit status; data octets
        //  0 - 3 the target WACN ID $BB800 and System ID $002, 4 - 6 the Target ID 2001 ($0007D1)
        const uint8_t data[8U] = { 0xBBU, 0x80U, 0x00U, 0x02U, 0x00U, 0x07U, 0xD1U, 0x00U };
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildInboundAMBT(TSBKO::ISP_STS_Q_RSP, 1001U, 0x56U, 0x78U, data)));
        const SuppDataMessage rsp = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(rsp.result == SuppDataResult::SUCCESS);
        REQUIRE(rsp.paramLen == 2U);
        CHECK(rsp.params[0U] == 0x56U);
        CHECK(rsp.params[1U] == 0x78U);
    }

    SECTION("Radio_Inhibit_From_A_Source_With_No_Address_Here") {
        // a console of another system: the extended EXT_FNCT CMD carries its Source ID as the argument, qualified
        //  by its home WACN ID and System ID
        injectSd(harness, sdDelivery(SuppDataFunction::RADIO_INHIBIT, foreign, own));
        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<AiredAMBT> ambts;
        drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_EXT_FNCT) == nullptr);
        const AiredAMBT* osp = findAMBT(ambts, TSBKO::IOSP_EXT_FNCT);
        REQUIRE(osp != nullptr);
        REQUIRE(osp->data.size() >= 8U);
        CHECK(osp->header.getBlocksToFollow() == 1U);
        CHECK(osp->header.getLLId() == 1001U);
        CHECK(osp->header.getAMBTField8() == 0xBBU);
        CHECK(osp->header.getAMBTField9() == 0x80U);
        CHECK(osp->data[0U] == 0x00U);
        CHECK(osp->data[1U] == 0x03U);
        CHECK((((uint32_t)osp->data[2U] << 8) | osp->data[3U]) == ExtendedFunctions::INHIBIT);
        CHECK(getUint24(osp->data.data(), 4U) == 3003U);

        // the extended EXT_FNCT_RSP: header LLID the responding unit, octets 8 - 9 and data octets 0 - 1 the
        //  target WACN ID and System ID, 2 - 3 the function, 4 - 6 the argument (the target's Source ID)
        const uint32_t tsduBefore = harness.network()->tsduWriteCount();
        const uint8_t data[8U] = { 0x00U, 0x03U, 0x00U, 0xFFU, 0x00U, 0x0BU, 0xBBU, 0x00U };
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildInboundAMBT(TSBKO::IOSP_EXT_FNCT, 1001U, 0xBBU, 0x80U, data)));
        CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
        CHECK(harness.network()->tsduWriteCount() == tsduBefore);
    }

    SECTION("Radio_Uninhibit_And_Check_Acknowledged") {
        injectSd(harness, sdDelivery(SuppDataFunction::RADIO_CHECK, own, roamer, 0x1U));
        injectSd(harness, sdDelivery(SuppDataFunction::RADIO_UNINHIBIT, own, roamer, 0x2U));
        drainTSBKs(*harness.m_control);

        buildExtFunctionResponse((uint16_t)ExtendedFunctions::UNINHIBIT_ACK, 1001U, 9000000U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        SuppDataMessage rsp = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(rsp.txnId == 0x2U);
        CHECK(rsp.function == SuppDataFunction::RADIO_UNINHIBIT);
        CHECK(rsp.result == SuppDataResult::SUCCESS);

        buildExtFunctionResponse((uint16_t)ExtendedFunctions::CHECK_ACK, 1001U, 9000000U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        rsp = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(rsp.txnId == 0x1U);
        CHECK(rsp.result == SuppDataResult::SUCCESS);
    }

    SECTION("Radio_Inhibit_And_Uninhibit_Of_A_Roamer_Are_Recorded_In_Its_Profile") {
        // the serving side records the condition as it airs the inhibit, acknowledged or not (TIA-102.AABD-B 13.3.1)
        p25::RoamingClient* client = HostTestHooks::p25RoamingClient(*harness.m_control);
        REQUIRE(client != nullptr);
        p25::RoamingClient::Profile profile;
        REQUIRE(client->roamerProfile(roamer, profile));
        CHECK_FALSE(profile.inhibited);
        injectSd(harness, sdDelivery(SuppDataFunction::RADIO_INHIBIT, own, roamer, 0x3U));
        drainTSBKs(*harness.m_control);
        REQUIRE(client->roamerProfile(roamer, profile));
        CHECK(profile.inhibited);

        // an uninhibit the unit does not acknowledge stays pending, and the unit is a normal unit meanwhile, so that
        //  the site does not inhibit it again (TIA-102.AABD-B 13.4, 13.4.1)
        HostTestHooks::p25ClockU2U(*harness.m_control, 2500U);
        injectSd(harness, sdDelivery(SuppDataFunction::RADIO_UNINHIBIT, own, roamer, 0x4U));
        drainTSBKs(*harness.m_control);
        HostTestHooks::p25ClockU2U(*harness.m_control, 2500U);
        CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_UNSUCCESSFUL_FWD);
        REQUIRE(client->roamerProfile(roamer, profile));
        CHECK_FALSE(profile.inhibited);

        // an acknowledged one clears it
        injectSd(harness, sdDelivery(SuppDataFunction::RADIO_UNINHIBIT, own, roamer, 0x5U));
        drainTSBKs(*harness.m_control);
        buildExtFunctionResponse((uint16_t)ExtendedFunctions::UNINHIBIT_ACK, 1001U, 9000000U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        const SuppDataMessage rsp = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(rsp.txnId == 0x5U);
        CHECK(rsp.result == SuppDataResult::SUCCESS);
        REQUIRE(client->roamerProfile(roamer, profile));
        CHECK_FALSE(profile.inhibited);
    }

    SECTION("No_Acknowledgement_Repeated_Then_Unsuccessful") {
        injectSd(harness, sdDelivery(SuppDataFunction::CALL_ALERT, roamer, own));
        REQUIRE(airedAMBT(*harness.m_control, TSBKO::IOSP_CALL_ALRT));

        // aired again each second, answered before the FNE's local timer
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        CHECK(airedAMBT(*harness.m_control, TSBKO::IOSP_CALL_ALRT));
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).empty());
        HostTestHooks::p25ClockU2U(*harness.m_control, 1500U);
        const SuppDataMessage rsp = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(rsp.result == SuppDataResult::SDE_UNSUCCESSFUL_FWD);

        // a late acknowledgement is not answered again
        buildAckResponseUnit(1001U, 9000000U, TSBKO::IOSP_CALL_ALRT, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).size() == 1U);
    }

    SECTION("Secondary_Response_Ends_The_Repeats") {
        SuppDataMessage msg = sdDelivery(SuppDataFunction::CALL_ALERT, roamer, own);
        injectSd(harness, msg);
        drainTSBKs(*harness.m_control);
        msg.subFunc = network::NET_SUBFUNC::ROAM_SD_SRSP;
        msg.targetRole = 0U;
        msg.result = SuppDataResult::SUCCESS;
        injectSd(harness, msg);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        CHECK_FALSE(airedAMBT(*harness.m_control, TSBKO::IOSP_CALL_ALRT));
        HostTestHooks::p25ClockU2U(*harness.m_control, 2000U);
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).empty());
    }

    SECTION("Unit_Not_Registered_Here") {
        injectSd(harness, sdDelivery(SuppDataFunction::CALL_ALERT, roamer, SUID{ 0xBB800U, 0x001U, 1005U }));
        CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_SU_NR_AT_SERVING);
        CHECK_FALSE(airedAMBT(*harness.m_control, TSBKO::IOSP_CALL_ALRT));

        injectSd(harness, sdDelivery(SuppDataFunction::CALL_ALERT, roamer, foreign, 0x2U));
        CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_SU_NR_AT_SERVING);
    }

    SECTION("Functions_Not_Delivered_By_A_Host") {
        // IOSP_RAD_MON::encode() does not lay out a usable RAD_MON_CMD, so a radio unit monitor is not aired either
        const uint8_t functions[] = { SuppDataFunction::RADIO_DETACH, SuppDataFunction::INDIV_REGROUP,
            SuppDataFunction::INDIV_REGROUP_CANCEL, SuppDataFunction::RADIO_UNIT_MONITOR };
        uint32_t txnId = 0x10U;
        for (uint8_t function : functions) {
            SuppDataMessage msg = sdDelivery(function, own, roamer, txnId++);
            if (function == SuppDataFunction::INDIV_REGROUP) {
                msg.paramLen = 6U;
            }
            else if (function == SuppDataFunction::RADIO_UNIT_MONITOR) {
                msg.paramLen = 1U;
                msg.params[0U] = 0x03U;
            }
            injectSd(harness, msg);
            CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_UNSUCCESSFUL_FWD);
        }

        // the enhanced (eleven octet) radio unit monitor
        SuppDataMessage msg = sdDelivery(SuppDataFunction::RADIO_UNIT_MONITOR, own, roamer, txnId++);
        msg.paramLen = 11U;
        injectSd(harness, msg);
        CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_UNSUCCESSFUL_FWD);
        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<AiredAMBT> ambts;
        drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
        CHECK(tsbks.empty());
        CHECK(ambts.empty());

        // a call alert from a unit with no address here is delivered in the extended format, naming the source by
        //  its full identity and its Source Address as "No unit"
        const size_t answers = sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).size();
        injectSd(harness, sdDelivery(SuppDataFunction::CALL_ALERT, foreign, own, txnId++));
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).size() == answers);
        drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
        const AiredAMBT* osp = findAMBT(ambts, TSBKO::IOSP_CALL_ALRT);
        REQUIRE(osp != nullptr);
        checkExtendedOSP(*osp, 1001U, 0xBB800U, 0x003U, 3003U, 0U, 0xBB800U, 0x001U, 1001U);
    }

    SECTION("Calling_Serving_Role_Not_Taken") {
        SuppDataMessage msg = sdDelivery(SuppDataFunction::CALL_ALERT, roamer, own);
        msg.targetRole = SuppDataRole::CALLING_SERVING;
        injectSd(harness, msg);
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).empty());
        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<AiredAMBT> ambts;
        drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
        CHECK(tsbks.empty());
        CHECK(ambts.empty());
    }
}

/**
 * @brief Builds an independently encoded abbreviated LOC_REG_REQ ISP TSBK (TIA-102.AABC-D 6.1): octet 4 LRA, octets
 *  5-6 Group Address, octets 7-9 Source Address.
 * @param srcId Source Address (WUID).
 * @param groupId Group Address.
 * @param raw The buffer to store the constructed TSBK.
 */
static void buildLocRegRequest(uint32_t srcId, uint16_t groupId, uint8_t* raw)
{
    ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | p25::defines::TSBKO::ISP_LOC_REG_REQ;
    raw[1U] = p25::defines::MFG_STANDARD;
    raw[4U] = 0x01U;                                                                // LRA
    raw[5U] = (groupId >> 8) & 0xFFU;                                               // Group Address
    raw[6U] = groupId & 0xFFU;
    SET_UINT24(srcId, raw, 7U);                                                     // Source Address
    edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
}

/**
 * @brief Drains queued RF frames and gets the extended function of every EXT_FNCT CMD aired, abbreviated (octets 2-3)
 *  or extended (data octets 2-3).
 * @param control P25 controller.
 * @returns std::vector<uint16_t> Extended functions, in airing order (abbreviated first).
 */
static std::vector<uint16_t> drainExtFunctions(p25::Control& control)
{
    std::vector<std::vector<uint8_t>> tsbks;
    std::vector<AiredAMBT> ambts;
    drainTSBKsAndAMBTs(control, tsbks, ambts);

    std::vector<uint16_t> out;
    for (const std::vector<uint8_t>& tsbk : tsbks) {
        if ((tsbk[0U] & 0x3FU) == p25::defines::TSBKO::IOSP_EXT_FNCT) {
            out.push_back((uint16_t)((tsbk[2U] << 8) | tsbk[3U]));
        }
    }
    for (const AiredAMBT& ambt : ambts) {
        if (ambt.header.getAMBTOpcode() == p25::defines::TSBKO::IOSP_EXT_FNCT && ambt.data.size() >= 4U) {
            out.push_back((uint16_t)((ambt.data[2U] << 8) | ambt.data[3U]));
        }
    }
    return out;
}

TEST_CASE("P25 roaming serving host holds an unacknowledged uninhibit of a roamer pending and airs it again at its next affiliation or location registration",
    "[p25][host][roaming][sd][inhibit]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);
    const SUID own = { 0xBB800U, 0x001U, 1001U };
    const SUID roamer = { 0xBB800U, 0x002U, 2001U };
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    p25::RoamingClient* client = HostTestHooks::p25RoamingClient(*harness.m_control);
    REQUIRE(client != nullptr);
    p25::RoamingClient::Profile profile;

    // the roamer is inhibited, then its uninhibit, delivered twice (a retransmitted request), is aired as one
    //  transaction and never acknowledged
    injectSd(harness, sdDelivery(SuppDataFunction::RADIO_INHIBIT, own, roamer, 0x3U));
    buildExtFunctionResponse((uint16_t)ExtendedFunctions::INHIBIT_ACK, 1001U, 9000000U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    drainTSBKs(*harness.m_control);
    REQUIRE(client->roamerProfile(roamer, profile));
    CHECK(profile.inhibited);
    HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_SD_LINGER_MS);
    const size_t inhibitRsps = sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).size();

    injectSd(harness, sdDelivery(SuppDataFunction::RADIO_UNINHIBIT, own, roamer, 0x4U));
    injectSd(harness, sdDelivery(SuppDataFunction::RADIO_UNINHIBIT, own, roamer, 0x4U));
    CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::UNINHIBIT });
    HostTestHooks::p25ClockU2U(*harness.m_control, 2500U);
    drainTSBKs(*harness.m_control);
    REQUIRE(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).size() == inhibitRsps + 1U);
    CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_UNSUCCESSFUL_FWD);

    // pending: a normal unit, so that no inhibit is aired at it (TIA-102.AABD-B 13.4, 13.4.1)
    REQUIRE(client->roamerProfile(roamer, profile));
    CHECK_FALSE(profile.inhibited);

    // no loop: nothing is aired until the roamer makes its presence known
    for (uint32_t i = 0U; i < 10U; i++) {
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
    }
    CHECK(drainExtFunctions(*harness.m_control).empty());
    const size_t rspBefore = sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).size();

    SECTION("Affiliation") {
        buildGroupAffRequest(9000000U, 0x001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);

        // aired after the answer to the affiliation, on the delivery repeat schedule
        CHECK(drainExtFunctions(*harness.m_control).empty());
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::UNINHIBIT });

        // a second affiliation while it is on air starts nothing more
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        drainTSBKs(*harness.m_control);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::UNINHIBIT });

        // the acknowledgement ends it; it belongs to no transaction, so no SD_RSP is sent
        buildExtFunctionResponse((uint16_t)ExtendedFunctions::UNINHIBIT_ACK, 1001U, 9000000U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).size() == rspBefore);
        REQUIRE(client->roamerProfile(roamer, profile));
        CHECK_FALSE(profile.inhibited);

        // nothing is pending any more
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_SD_LINGER_MS);
        drainTSBKs(*harness.m_control);
        buildGroupAffRequest(9000000U, 0x001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        CHECK(drainExtFunctions(*harness.m_control).empty());
    }

    SECTION("Location_Registration") {
        buildLocRegRequest(9000000U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        drainTSBKs(*harness.m_control);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::UNINHIBIT });

        // not acknowledged again: it stays pending, with nothing answered, until the next presence
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        drainTSBKs(*harness.m_control);
        for (uint32_t i = 0U; i < 10U; i++) {
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        }
        CHECK(drainExtFunctions(*harness.m_control).empty());
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).size() == rspBefore);

        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        drainTSBKs(*harness.m_control);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::UNINHIBIT });
    }

    SECTION("A_New_Inhibit_Replaces_It") {
        injectSd(harness, sdDelivery(SuppDataFunction::RADIO_INHIBIT, own, roamer, 0x5U));
        drainTSBKs(*harness.m_control);
        REQUIRE(client->roamerProfile(roamer, profile));
        CHECK(profile.inhibited);
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_SD_LINGER_MS);
        drainTSBKs(*harness.m_control);

        buildGroupAffRequest(9000000U, 0x001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        CHECK(drainExtFunctions(*harness.m_control).empty());
    }
}

/** @brief One extended function trunking block as aired: the function, its argument and the unit it targets. */
struct AiredExtFunction {
    uint16_t function;                  //!< Extended function.
    uint32_t argument;                  //!< Argument (the source address of a command).
    uint32_t target;                    //!< Target address.

    bool operator==(const AiredExtFunction& other) const
    {
        return function == other.function && argument == other.argument && target == other.target;
    }
};

/**
 * @brief Drains the aired trunking blocks and lists the abbreviated extended function blocks with their addresses.
 * @param control P25 controller.
 * @returns std::vector<AiredExtFunction> Extended functions, in airing order.
 */
static std::vector<AiredExtFunction> drainExtFunctionFrames(p25::Control& control)
{
    std::vector<std::vector<uint8_t>> tsbks;
    std::vector<AiredAMBT> ambts;
    drainTSBKsAndAMBTs(control, tsbks, ambts);

    std::vector<AiredExtFunction> out;
    for (const std::vector<uint8_t>& tsbk : tsbks) {
        if ((tsbk[0U] & 0x3FU) == p25::defines::TSBKO::IOSP_EXT_FNCT) {
            AiredExtFunction frame;
            frame.function = (uint16_t)((tsbk[2U] << 8) | tsbk[3U]);
            frame.argument = GET_UINT24(tsbk.data(), 4U);
            frame.target = GET_UINT24(tsbk.data(), 7U);
            out.push_back(frame);
        }
    }
    return out;
}

TEST_CASE("P25 own unit uninhibit not acknowledged at a site is held pending by its address and aired again at its next registration",
    "[p25][host][roaming][sd][inhibit]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    // an uninhibit delivered from the FNE to one of this site's own units that the unit does not acknowledge is held
    //  pending (TIA-102.AABD-B 13.4.1) and aired again from the FNE address at the unit's next affiliation
    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);
    const SUID own = { 0xBB800U, 0x001U, 1001U };
    const SUID roamer = { 0xBB800U, 0x002U, 2001U };
    uint8_t raw[P25_TSBK_LENGTH_BYTES];

    injectSd(harness, sdDelivery(SuppDataFunction::RADIO_UNINHIBIT, roamer, own, 0x7U));
    CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::UNINHIBIT });
    HostTestHooks::p25ClockU2U(*harness.m_control, 2500U);
    drainTSBKs(*harness.m_control);
    CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_UNSUCCESSFUL_FWD);

    // nothing is aired again until the unit makes its presence known
    for (uint32_t i = 0U; i < 5U; i++) {
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
    }
    CHECK(drainExtFunctions(*harness.m_control).empty());

    buildGroupAffRequest(1001U, 0x001U, 500U, raw);
    HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
    const std::vector<AiredExtFunction> again = drainExtFunctionFrames(*harness.m_control);
    REQUIRE_FALSE(again.empty());
    for (const AiredExtFunction& frame : again) {
        CHECK(frame == AiredExtFunction{ ExtendedFunctions::UNINHIBIT, WUID_FNE, 1001U });
    }

    // the unit's acknowledgement ends it
    buildExtFunctionResponse((uint16_t)ExtendedFunctions::UNINHIBIT_ACK, WUID_FNE, 1001U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    drainTSBKs(*harness.m_control);
    buildLocRegRequest(1001U, 500U, raw);
    HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
    CHECK(drainExtFunctions(*harness.m_control).empty());
}

TEST_CASE("P25 extended status query response that answers no delivery is consumed with or without roaming", "[p25][host][roaming][sd]")
{
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    HostTestHooks::p25SetSiteData(*harness.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
    HostTestHooks::p25ConfigureU2U(*harness.m_control, false);                  // a control channel, roaming off
    HostTestHooks::p25RegisterUnit(*harness.m_control, 1001U);
    drainTSBKs(*harness.m_control);

    // the local path reads only the abbreviated response; the extended one is not written to the network
    const uint32_t tsduBefore = harness.network()->tsduWriteCount();
    const uint8_t data[8U] = { 0xBBU, 0x80U, 0x00U, 0x01U, 0x00U, 0x03U, 0xEAU, 0x00U };
    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildInboundAMBT(TSBKO::ISP_STS_Q_RSP, 1001U, 0x12U, 0x34U, data)));
    CHECK(harness.network()->tsduWriteCount() == tsduBefore);

    prepareSuppData(harness);
    drainTSBKs(*harness.m_control);
    const uint32_t tsduRoaming = harness.network()->tsduWriteCount();
    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildInboundAMBT(TSBKO::ISP_STS_Q_RSP, 1001U, 0x12U, 0x34U, data)));
    CHECK(harness.network()->tsduWriteCount() == tsduRoaming);
    CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).empty());
}

/** @brief General FNE address of the site's system ($BB800.$001), the source of an operator's request (BACD 2.1.1). */
static const network::roaming::SUID SD_SITE_FNE = { 0xBB800U, 0x001U, p25::defines::WUID_FNE };

/**
 * @brief Builds the delivery the FNE sends back to this host for an operator's request once the roamer's home has
 *  accepted it: the request as the host sent it, asking for the destination serving role on a new hop.
 * @param req Request the host sent.
 * @param txnId Transaction ID of the FNE's hop.
 * @returns network::roaming::SuppDataMessage Delivery.
 */
static network::roaming::SuppDataMessage operatorDelivery(const network::roaming::SuppDataMessage& req, uint32_t txnId)
{
    network::roaming::SuppDataMessage msg = req;
    msg.txnId = txnId;
    msg.hopCount = network::roaming::ROAM_DEFAULT_HOP_COUNT;
    msg.affGroup = network::roaming::SGID();
    msg.targetRole = network::roaming::SuppDataRole::CALLED_SERVING;
    return msg;
}

TEST_CASE("P25 operator radio inhibit and uninhibit of a roamer from the host REST interface are sent to its home with nothing aired",
    "[p25][host][roaming][rest][inhibit]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const std::pair<uint32_t, uint8_t> commands[] = {
        { ExtendedFunctions::INHIBIT, SuppDataFunction::RADIO_INHIBIT },
        { ExtendedFunctions::UNINHIBIT, SuppDataFunction::RADIO_UNINHIBIT }
    };

    for (const auto& command : commands) {
        DYNAMIC_SECTION("function_" << (uint32_t)command.second) {
            const TSBKSiteDataGuard siteDataGuard;
            P25HostHarness harness(true, true, 0U, 1U, false, false, true);
            prepareSuppData(harness);
            p25::RoamingClient* client = HostTestHooks::p25RoamingClient(*harness.m_control);
            REQUIRE(client != nullptr);
            p25::RoamingClient::Profile profile;
            drainTSBKs(*harness.m_control);
            const uint32_t tsduBefore = harness.network()->tsduWriteCount();

            // the request goes to the FNE as calling serving, the operator named by this system's General FNE address
            //  (BACD 2.1.1.11, 2.1.1.12, 2.1.1 item 3), the roamer by its home identity
            REQUIRE(harness.m_control->writeRF_OperatorExtFunc(command.first, WUID_FNE, 9000000U));
            const SuppDataMessage req = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
            CHECK(req.targetRole == SuppDataRole::CALLING_SERVING);
            CHECK(req.function == command.second);
            CHECK(req.source == SD_SITE_FNE);
            CHECK_FALSE(req.groupDest);
            CHECK(req.destUnit == SUID{ 0xBB800U, 0x002U, 2001U });
            CHECK(req.tagRfss == SD_SITE);
            CHECK(req.txnId != 0U);
            CHECK(req.paramLen == 0U);
            CHECK(req.affGroup == SGID());

            // the source SUID as written (TN.1000 octets 16-23: WACN ID, System ID, Unit ID) and the function (octet 40)
            const std::vector<uint8_t>& bytes = harness.network()->roamingWrites().back().data;
            REQUIRE(bytes.size() >= 49U);
            const std::vector<uint8_t> source(bytes.begin() + 16, bytes.begin() + 24);
            CHECK(source == std::vector<uint8_t>{ 0x0BU, 0xB8U, 0x00U, 0x00U, 0x01U, 0xFFU, 0xFFU, 0xFCU });
            CHECK(bytes[40U] == command.second);

            // nothing is aired for the request itself, and the roamer's profile is unchanged until the home's delivery
            std::vector<std::vector<uint8_t>> tsbks;
            std::vector<AiredAMBT> ambts;
            drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
            CHECK(tsbks.empty());
            CHECK(ambts.empty());
            REQUIRE(client->roamerProfile(SUID{ 0xBB800U, 0x002U, 2001U }, profile));
            CHECK_FALSE(profile.inhibited);
            CHECK(HostTestHooks::p25SuppDataRequestCount(*harness.m_control) == 1U);

            SECTION("Repeated_While_Waiting_Not_Sent_Again") {
                REQUIRE(harness.m_control->writeRF_OperatorExtFunc(command.first, WUID_FNE, 9000000U));
                CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
                drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
                CHECK(tsbks.empty());
                CHECK(ambts.empty());
            }

            SECTION("Retransmitted_Unchanged_Until_Answered") {
                HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_RETRANSMIT_T1_MS);
                std::vector<std::vector<uint8_t>> copies;
                for (const auto& write : harness.network()->roamingWrites()) {
                    if (write.subFunc == network::NET_SUBFUNC::ROAM_SD_REQ) {
                        copies.push_back(write.data);
                    }
                }
                REQUIRE(copies.size() == 2U);
                CHECK(copies[1U] == copies[0U]);

                // the answer ends it, logged only
                answerSd(harness, req, SuppDataResult::SUCCESS);
                CHECK(HostTestHooks::p25SuppDataRequestCount(*harness.m_control) == 0U);
                drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
                CHECK(tsbks.empty());
                CHECK(ambts.empty());
            }

            SECTION("Refused_Answer_Aired_To_Nobody") {
                // the operator's FNE or the roamer's home refused it: no DENY_RSP is aired, to the WUID or anyone
                answerSd(harness, req, SuppDataResult::SDE_CALLING_NOT_AUTH);
                CHECK(HostTestHooks::p25SuppDataRequestCount(*harness.m_control) == 0U);
                drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
                CHECK(tsbks.empty());
                CHECK(ambts.empty());

                answerSd(harness, req, SuppDataResult::SDE_CALLED_NOT_AUTH);
                drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
                CHECK(tsbks.empty());
                CHECK(ambts.empty());
            }

            SECTION("Unanswered_Times_Out_With_Nothing_Aired") {
                for (uint32_t t = 0U; t < ROAM_SD_END2END_TIMEOUT_MS + 1500U; t += 100U) {
                    HostTestHooks::p25ClockU2U(*harness.m_control, 100U);
                }
                CHECK(HostTestHooks::p25SuppDataRequestCount(*harness.m_control) == 0U);
                drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
                CHECK(tsbks.empty());
                CHECK(ambts.empty());
            }

            // the WUID never reaches the network as a trunking block
            CHECK(harness.network()->tsduWriteCount() == tsduBefore);
        }
    }
}

TEST_CASE("P25 operator radio inhibit or uninhibit of a roamer fails with nothing aired when it cannot be sent to its home",
    "[p25][host][roaming][rest][inhibit]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);
    drainTSBKs(*harness.m_control);

    // roaming is no longer negotiated on the FNE link: the command fails, with no fallback to airing it here
    harness.network()->deactivateRoamingForTest();
    CHECK_FALSE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::INHIBIT, WUID_FNE, 9000000U));
    CHECK_FALSE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::UNINHIBIT, WUID_FNE, 9000000U));
    for (uint32_t i = 0U; i < 5U; i++) {
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
    }

    CHECK(drainExtFunctions(*harness.m_control).empty());
    CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_REQ).empty());
    p25::RoamingClient::Profile profile;
    REQUIRE(HostTestHooks::p25RoamingClient(*harness.m_control)->roamerProfile(SUID{ 0xBB800U, 0x002U, 2001U }, profile));
    CHECK_FALSE(profile.inhibited);
}

TEST_CASE("P25 operator radio inhibit and uninhibit of a roamer are aired, repeated and recorded when its home's delivery comes back",
    "[p25][host][roaming][rest][inhibit]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);
    const SUID roamer = { 0xBB800U, 0x002U, 2001U };
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    p25::RoamingClient* client = HostTestHooks::p25RoamingClient(*harness.m_control);
    REQUIRE(client != nullptr);
    p25::RoamingClient::Profile profile;
    drainTSBKs(*harness.m_control);
    const uint32_t tsduBefore = harness.network()->tsduWriteCount();

    // the operator's inhibit goes to the home; the home's delivery is aired in the extended format, recorded from the
    //  command on and repeated until the roamer acknowledges it (TIA-102.AABD-B 13.3.1)
    REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::INHIBIT, WUID_FNE, 9000000U));
    const SuppDataMessage inhibitReq = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
    CHECK(drainExtFunctions(*harness.m_control).empty());
    injectSd(harness, operatorDelivery(inhibitReq, 0x31U));
    std::vector<std::vector<uint8_t>> tsbks;
    std::vector<AiredAMBT> ambts;
    drainTSBKsAndAMBTs(*harness.m_control, tsbks, ambts);
    CHECK(findTSBK(tsbks, TSBKO::IOSP_EXT_FNCT) == nullptr);
    REQUIRE(findAMBT(ambts, TSBKO::IOSP_EXT_FNCT) != nullptr);
    REQUIRE(client->roamerProfile(roamer, profile));
    CHECK(profile.inhibited);
    HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
    CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::INHIBIT });

    // the roamer's acknowledgement is matched and answered toward the home; the request's own answer airs nothing
    buildExtFunctionResponse((uint16_t)ExtendedFunctions::INHIBIT_ACK, WUID_FNE, 9000000U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    const SuppDataMessage inhibitRsp = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP);
    CHECK(inhibitRsp.txnId == 0x31U);
    CHECK(inhibitRsp.result == SuppDataResult::SUCCESS);
    answerSd(harness, inhibitReq, SuppDataResult::SUCCESS);
    HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
    CHECK(drainExtFunctions(*harness.m_control).empty());
    REQUIRE(client->roamerProfile(roamer, profile));
    CHECK(profile.inhibited);
    HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_SD_LINGER_MS);
    drainTSBKs(*harness.m_control);

    // the operator's uninhibit, the same way (TIA-102.AABD-B 13.4.1)
    REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::UNINHIBIT, WUID_FNE, 9000000U));
    const SuppDataMessage uninhibitReq = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
    CHECK(uninhibitReq.function == SuppDataFunction::RADIO_UNINHIBIT);
    CHECK(drainExtFunctions(*harness.m_control).empty());
    const SuppDataMessage uninhibit = operatorDelivery(uninhibitReq, 0x32U);
    injectSd(harness, uninhibit);
    CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::UNINHIBIT });
    HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
    CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::UNINHIBIT });
    REQUIRE(client->roamerProfile(roamer, profile));
    CHECK(profile.inhibited);
    const size_t rspBefore = sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).size();

    SECTION("Acknowledged") {
        buildExtFunctionResponse((uint16_t)ExtendedFunctions::UNINHIBIT_ACK, WUID_FNE, 9000000U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        REQUIRE(client->roamerProfile(roamer, profile));
        CHECK_FALSE(profile.inhibited);
        CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);

        // nothing more is aired, and nothing is pending for the next affiliation
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        CHECK(drainExtFunctions(*harness.m_control).empty());
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_SD_LINGER_MS);
        drainTSBKs(*harness.m_control);
        buildGroupAffRequest(9000000U, 0x001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        CHECK(drainExtFunctions(*harness.m_control).empty());
    }

    SECTION("Retransmitted_Delivery_Is_One_Air_Transaction") {
        // a copy of the delivery on the hop starts nothing new; the one transaction is answered once
        injectSd(harness, uninhibit);
        CHECK(drainExtFunctions(*harness.m_control).empty());
        buildExtFunctionResponse((uint16_t)ExtendedFunctions::UNINHIBIT_ACK, WUID_FNE, 9000000U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).size() == rspBefore + 1U);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        CHECK(drainExtFunctions(*harness.m_control).empty());
    }

    SECTION("Unacknowledged") {
        // the delivery time ends: answered unsuccessful toward the home, pending here, a normal unit meanwhile
        //  (TIA-102.AABD-B 13.4, 13.4.1)
        HostTestHooks::p25ClockU2U(*harness.m_control, 2500U);
        drainTSBKs(*harness.m_control);
        CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_UNSUCCESSFUL_FWD);
        REQUIRE(client->roamerProfile(roamer, profile));
        CHECK_FALSE(profile.inhibited);
        for (uint32_t i = 0U; i < 10U; i++) {
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        }
        CHECK(drainExtFunctions(*harness.m_control).empty());

        SECTION("Aired_Again_At_Affiliation") {
            buildGroupAffRequest(9000000U, 0x001U, 500U, raw);
            HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
            CHECK(drainExtFunctions(*harness.m_control).empty());
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
            CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::UNINHIBIT });
        }

        SECTION("Aired_Again_At_Location_Registration") {
            buildLocRegRequest(9000000U, 500U, raw);
            HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
            drainTSBKs(*harness.m_control);
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
            CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::UNINHIBIT });
        }

        SECTION("A_New_Operator_Inhibit_Replaces_It_When_Its_Delivery_Comes_Back") {
            REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::INHIBIT, WUID_FNE, 9000000U));
            injectSd(harness, operatorDelivery(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ), 0x33U));
            REQUIRE(client->roamerProfile(roamer, profile));
            CHECK(profile.inhibited);
            HostTestHooks::p25ClockU2U(*harness.m_control, 2500U);
            HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_SD_LINGER_MS);
            drainTSBKs(*harness.m_control);

            buildGroupAffRequest(9000000U, 0x001U, 500U, raw);
            HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
            CHECK(drainExtFunctions(*harness.m_control).empty());
        }
    }

    // the WUID never reaches the network as a trunking block
    CHECK(harness.network()->tsduWriteCount() == tsduBefore);
}

TEST_CASE("P25 operator radio inhibit of a roamer replaces an uninhibit pending at the site once its home's delivery comes back",
    "[p25][host][roaming][rest][inhibit]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);
    const SUID own = { 0xBB800U, 0x001U, 1001U };
    const SUID roamer = { 0xBB800U, 0x002U, 2001U };
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    p25::RoamingClient* client = HostTestHooks::p25RoamingClient(*harness.m_control);
    REQUIRE(client != nullptr);
    p25::RoamingClient::Profile profile;

    // an uninhibit delivered from the FNE is not acknowledged and is held pending
    injectSd(harness, sdDelivery(SuppDataFunction::RADIO_UNINHIBIT, own, roamer, 0x9U));
    CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::UNINHIBIT });
    HostTestHooks::p25ClockU2U(*harness.m_control, 2500U);
    drainTSBKs(*harness.m_control);
    CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_UNSUCCESSFUL_FWD);

    // the operator's inhibit goes to the home; its delivery replaces the pending uninhibit and is recorded
    REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::INHIBIT, WUID_FNE, 9000000U));
    injectSd(harness, operatorDelivery(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ), 0xAU));
    REQUIRE(client->roamerProfile(roamer, profile));
    CHECK(profile.inhibited);
    buildExtFunctionResponse((uint16_t)ExtendedFunctions::INHIBIT_ACK, WUID_FNE, 9000000U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_SD_LINGER_MS);
    drainTSBKs(*harness.m_control);

    buildLocRegRequest(9000000U, 500U, raw);
    HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
    drainTSBKs(*harness.m_control);
    HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
    CHECK(drainExtFunctions(*harness.m_control).empty());
    REQUIRE(client->roamerProfile(roamer, profile));
    CHECK(profile.inhibited);
}

TEST_CASE("P25 operator radio check of a roamer and commands to an own unit from the host REST interface are aired at the site as before",
    "[p25][host][roaming][rest][inhibit]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);
    const SUID roamer = { 0xBB800U, 0x002U, 2001U };
    p25::RoamingClient* client = HostTestHooks::p25RoamingClient(*harness.m_control);
    REQUIRE(client != nullptr);
    p25::RoamingClient::Profile profile;
    drainTSBKs(*harness.m_control);

    SECTION("Roamer_Check_Aired_Once_Not_Sent") {
        REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::CHECK, WUID_FNE, 9000000U));
        CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::CHECK });
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_REQ).empty());
        REQUIRE(client->roamerProfile(roamer, profile));
        CHECK_FALSE(profile.inhibited);
    }

    SECTION("Own_Unit_Inhibit_And_Uninhibit_Aired_Once_And_The_Unacknowledged_Uninhibit_Again_At_Affiliation") {
        REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::INHIBIT, WUID_FNE, 1001U));
        REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::UNINHIBIT, WUID_FNE, 1001U));
        // the abbreviated command is written as the local path writes it (each twice), and never repeated after
        CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::INHIBIT, ExtendedFunctions::INHIBIT,
            ExtendedFunctions::UNINHIBIT, ExtendedFunctions::UNINHIBIT });
        for (uint32_t i = 0U; i < 5U; i++) {
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        }
        CHECK(drainExtFunctions(*harness.m_control).empty());

        // the uninhibit the unit did not acknowledge is aired again at its next affiliation, the inhibit is not
        uint8_t raw[P25_TSBK_LENGTH_BYTES];
        buildGroupAffRequest(1001U, 0x001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        const std::vector<uint16_t> again = drainExtFunctions(*harness.m_control);
        REQUIRE_FALSE(again.empty());
        for (uint16_t function : again) {
            CHECK(function == ExtendedFunctions::UNINHIBIT);
        }

        // nothing goes to the FNE, and the roamer's profile is untouched
        CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_REQ).empty());
        REQUIRE(client->roamerProfile(roamer, profile));
        CHECK_FALSE(profile.inhibited);
    }
}

TEST_CASE("P25 operator radio inhibit and uninhibit on a host without roaming are aired as before", "[p25][host][rest][inhibit]")
{
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    HostTestHooks::p25SetSiteData(*harness.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
    HostTestHooks::p25ConfigureU2U(*harness.m_control, false);                  // a control channel, roaming off
    HostTestHooks::p25RegisterUnit(*harness.m_control, 1001U);
    drainTSBKs(*harness.m_control);

    REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::INHIBIT, WUID_FNE, 1001U));
    REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::UNINHIBIT, WUID_FNE, 1001U));
    CHECK(drainExtFunctions(*harness.m_control) == std::vector<uint16_t>{ ExtendedFunctions::INHIBIT, ExtendedFunctions::INHIBIT,
        ExtendedFunctions::UNINHIBIT, ExtendedFunctions::UNINHIBIT });
    CHECK(harness.network()->roamingWrites().empty());
}

TEST_CASE("P25 own unit uninhibit from the host REST interface or the FNE is held pending until the unit acknowledges it",
    "[p25][host][rest][inhibit]")
{
    using namespace p25::defines;

    // a control channel host without roaming: the bytes of an operator's command are unchanged, and the uninhibit the
    //  unit does not acknowledge is aired again, once, at each of its next unit registrations, group affiliations and
    //  location registrations (TIA-102.AABD-B 13.4.1)
    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    HostTestHooks::p25SetSiteData(*harness.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
    HostTestHooks::p25ConfigureU2U(*harness.m_control, false);
    HostTestHooks::p25RegisterUnit(*harness.m_control, 1001U);
    drainTSBKs(*harness.m_control);
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    const AiredExtFunction uninhibit = { ExtendedFunctions::UNINHIBIT, WUID_FNE, 1001U };
    const AiredExtFunction inhibit = { ExtendedFunctions::INHIBIT, WUID_FNE, 1001U };

    // the frames of an uninhibit, as one command is aired
    const auto aired = [&](const std::vector<AiredExtFunction>& frames, const AiredExtFunction& expected) {
        REQUIRE_FALSE(frames.empty());
        for (const AiredExtFunction& frame : frames) {
            CHECK(frame == expected);
        }
    };

    SECTION("Aired_Again_At_Each_Registration_Until_Acknowledged") {
        REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::UNINHIBIT, WUID_FNE, 1001U));
        aired(drainExtFunctionFrames(*harness.m_control), uninhibit);

        // no repeat on its own
        for (uint32_t i = 0U; i < 5U; i++) {
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        }
        CHECK(drainExtFunctions(*harness.m_control).empty());

        // an affiliation, a location registration and a unit registration each airs it once more, and it stays pending
        buildGroupAffRequest(1001U, 0x001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        aired(drainExtFunctionFrames(*harness.m_control), uninhibit);
        buildLocRegRequest(1001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        aired(drainExtFunctionFrames(*harness.m_control), uninhibit);
        buildUnitRegRequest(0xBB800U, 0x001U, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        aired(drainExtFunctionFrames(*harness.m_control), uninhibit);
        for (uint32_t i = 0U; i < 5U; i++) {
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        }
        CHECK(drainExtFunctions(*harness.m_control).empty());

        // the unit's acknowledgement ends it
        buildExtFunctionResponse((uint16_t)ExtendedFunctions::UNINHIBIT_ACK, WUID_FNE, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        buildGroupAffRequest(1001U, 0x001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        buildLocRegRequest(1001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        CHECK(drainExtFunctions(*harness.m_control).empty());
    }

    SECTION("Acknowledged_At_Once_Nothing_Is_Pending") {
        REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::UNINHIBIT, WUID_FNE, 1001U));
        drainTSBKs(*harness.m_control);
        buildExtFunctionResponse((uint16_t)ExtendedFunctions::UNINHIBIT_ACK, WUID_FNE, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        buildGroupAffRequest(1001U, 0x001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        CHECK(drainExtFunctions(*harness.m_control).empty());
    }

    SECTION("A_New_Inhibit_Replaces_It") {
        REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::UNINHIBIT, WUID_FNE, 1001U));
        REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::INHIBIT, WUID_FNE, 1001U));
        drainTSBKs(*harness.m_control);
        buildGroupAffRequest(1001U, 0x001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        CHECK(drainExtFunctions(*harness.m_control).empty());

        // an inhibit acknowledged or not is not aired again; a later uninhibit is pending again
        REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::UNINHIBIT, WUID_FNE, 1001U));
        drainTSBKs(*harness.m_control);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        aired(drainExtFunctionFrames(*harness.m_control), uninhibit);
        (void)inhibit;
    }

    SECTION("A_Unit_Not_Registered_Yet_Gets_It_At_Its_Registration") {
        // the unit is off: the uninhibit is aired and not acknowledged
        REQUIRE(harness.m_control->writeRF_OperatorExtFunc(ExtendedFunctions::UNINHIBIT, WUID_FNE, 1002U));
        drainTSBKs(*harness.m_control);

        // a registration of another unit airs nothing for it
        buildLocRegRequest(1001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        CHECK(drainExtFunctions(*harness.m_control).empty());

        buildUnitRegRequest(0xBB800U, 0x001U, 1002U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        aired(drainExtFunctionFrames(*harness.m_control), AiredExtFunction{ ExtendedFunctions::UNINHIBIT, WUID_FNE, 1002U });
    }

    SECTION("The_FNE_Command_Aired_From_The_Network_Is_Held_For_A_Unit_Registered_Here") {
        // an uninhibit the FNE sends for a unit registered here is aired and held; one for a unit not registered here
        //  (a copy relayed to every site) is aired and not held
        buildExtFunctionResponse((uint16_t)ExtendedFunctions::UNINHIBIT, WUID_FNE, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessNetworkRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        buildExtFunctionResponse((uint16_t)ExtendedFunctions::UNINHIBIT, WUID_FNE, 1002U, raw);
        REQUIRE(HostTestHooks::p25ProcessNetworkRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);

        buildGroupAffRequest(1001U, 0x001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        aired(drainExtFunctionFrames(*harness.m_control), uninhibit);
        buildUnitRegRequest(0xBB800U, 0x001U, 1002U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        CHECK(drainExtFunctions(*harness.m_control).empty());

        // the unit's acknowledgement at another site, relayed from the network, ends it; an inhibit replaces it
        buildExtFunctionResponse((uint16_t)ExtendedFunctions::UNINHIBIT_ACK, WUID_FNE, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessNetworkRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        buildGroupAffRequest(1001U, 0x001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        CHECK(drainExtFunctions(*harness.m_control).empty());

        buildExtFunctionResponse((uint16_t)ExtendedFunctions::UNINHIBIT, WUID_FNE, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessNetworkRawTSBK(*harness.m_control, raw));
        buildExtFunctionResponse((uint16_t)ExtendedFunctions::INHIBIT, WUID_FNE, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessNetworkRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        buildGroupAffRequest(1001U, 0x001U, 500U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        CHECK(drainExtFunctions(*harness.m_control).empty());
    }
}

TEST_CASE("P25 supplementary data control keeps its requests and deliveries consistent while the RF thread and the main loop run at once",
    "[p25][host][roaming][sd][concurrency]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);
    p25::SuppDataControl* suppData = HostTestHooks::p25SuppData(*harness.m_control);
    const SUID own = { 0xBB800U, 0x001U, 1001U };
    const SUID roamer = { 0xBB800U, 0x002U, 2001U };
    const size_t answersBefore = sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP).size();
    const uint32_t ITERATIONS = 2000U;

    std::atomic<bool> start(false);
    std::atomic<bool> stop(false);

    // the modem RF thread, until the main loop is done: the roamer's call alert to own unit 1001 (acknowledged again
    //  while pending), and unit 1001's acknowledgement of a call alert delivered to it
    std::thread rf([&]() {
        p25::lc::tsbk::IOSP_CALL_ALRT request;
        request.setSrcId(9000000U);
        request.setDstId(1001U);
        p25::lc::tsbk::IOSP_ACK_RSP ack;
        ack.setAIV(true);
        ack.setService(TSBKO::IOSP_CALL_ALRT);
        ack.setSrcId(1001U);
        ack.setDstId(9000000U);
        while (!start.load()) {
            std::this_thread::yield();
        }

        while (!stop.load()) {
            suppData->processRF(&request, 9000000U, 1001U);
            suppData->processRF(&ack, 1001U, 9000000U);
        }
    });

    // the main loop: the FNE delivers a call alert from the roamer to unit 1001, and the clock runs (requests time out,
    //  deliveries are aired again, time out and linger)
    start.store(true);
    for (uint32_t i = 0U; i < ITERATIONS; i++) {
        SuppDataMessage msg = sdDelivery(SuppDataFunction::CALL_ALERT, roamer, own, 0x00100000U + i);
        msg.tagSeq = 0x00200000U + i;
        injectSd(harness, msg);
        suppData->clock(50U);
        drainTSBKs(*harness.m_control);
    }

    stop.store(true);
    rf.join();

    // the clock fails what is still waiting, then forgets it
    suppData->clock(ROAM_SD_GUARD_MS * 10U);
    suppData->clock(ROAM_SD_GUARD_MS * 10U);
    CHECK(HostTestHooks::p25SuppDataRequestCount(*harness.m_control) == 0U);
    CHECK(HostTestHooks::p25SuppDataDeliveryCount(*harness.m_control) == 0U);

    // each delivery was answered exactly once, by the unit's acknowledgement or by the local timeout
    const std::vector<SuppDataMessage> answers = sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_RSP);
    REQUIRE(answers.size() - answersBefore == ITERATIONS);
    std::vector<uint32_t> txnIds;
    for (auto it = answers.begin() + answersBefore; it != answers.end(); ++it) {
        txnIds.push_back(it->txnId);
    }

    std::sort(txnIds.begin(), txnIds.end());
    CHECK(std::adjacent_find(txnIds.begin(), txnIds.end()) == txnIds.end());
}

TEST_CASE("P25 emergency alarm from a roamer on a group homed elsewhere is sent as supplementary data and delivered at another site", "[p25][host][roaming][sd][emergency]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);
    harness.network()->setMasterP25CapableForTest(true);
    REQUIRE(registerRoamerOf(harness, 0x002U, 2001U) == 9000000U);

    // the roamer affiliates to its home group $BB800.$002.$01F4, served here on talkgroup 600
    REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(9000000U, 0xBB800U, 0x002U, 0x01F4U)));
    answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, RoamGroupStatus::REGISTERED);
    REQUIRE(HostTestHooks::p25IsGroupAff(*harness.m_control, 9000000U, 600U));
    drainTSBKs(*harness.m_control);
    const uint32_t tsduBefore = harness.network()->tsduWriteCount();

    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    buildEmergencyAlarmRequest(9000000U, 600U, 0x12U, 0x34U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));

    const SuppDataMessage req = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
    CHECK(req.function == SuppDataFunction::EMERG_ALARM);
    CHECK(req.targetRole == SuppDataRole::CALLING_SERVING);
    CHECK(req.source == SUID{ 0xBB800U, 0x002U, 2001U });
    CHECK(req.groupDest);
    CHECK(req.destGroup == GROUP_HOMED_ELSEWHERE);
    CHECK(req.affGroup == GROUP_HOMED_ELSEWHERE);
    CHECK(req.tagRfss == SD_SITE);
    REQUIRE(req.paramLen == 2U);
    CHECK(req.params[0U] == 0x12U);
    CHECK(req.params[1U] == 0x34U);

    // acknowledged on air as a local alarm, and shown to this system's own peers by the trunking block naming the roamer
    //  by its home identity on the talkgroup the group is served on here
    std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
    const std::vector<uint8_t>* ack = findTSBK(tsbks, TSBKO::IOSP_ACK_RSP);
    REQUIRE(ack != nullptr);
    CHECK(((*ack)[2U] & 0xC0U) == 0xC0U);                                          // AIV 1, EX 1: the roamer by its home identity
    CHECK(((*ack)[2U] & 0x3FU) == TSBKO::ISP_EMERG_ALRM_REQ);
    CHECK(getUint24(ack->data(), 3U) == 0xBB8000U); // WACN ID $BB800, System ID $002
    CHECK((*ack)[6U] == 0x02U);
    CHECK(getUint24(ack->data(), 7U) == 2001U);
    REQUIRE(harness.network()->tsduWriteCount() == tsduBefore + 1U);
    const auto& block = harness.network()->tsduWrites().back();
    CHECK(block.lco == TSBKO::ISP_EMERG_ALRM_REQ);
    CHECK(block.controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_ISP));
    CHECK(block.srcId == 2001U);
    CHECK(block.netId == 0xBB800U);
    CHECK(block.sysId == 0x002U);
    CHECK(block.dstId == 600U);
    CHECK(block.blockSrcId == 2001U);
    CHECK(block.blockDstId == 600U);

    SECTION("Result_Only_Reports_Delivery") {
        answerSd(harness, req, SuppDataResult::SDE_UNSUCCESSFUL_FWD);
        CHECK(drainTSBKs(*harness.m_control).empty());
        CHECK(HostTestHooks::p25SuppDataRequestCount(*harness.m_control) == 0U);
    }

    SECTION("Own_Request_Returned_Not_Repeated") {
        SuppDataMessage back = req;
        back.txnId = 0x0000ABCDU;
        back.targetRole = SuppDataRole::CALLED_SERVING;
        injectSd(harness, back);
        const SuppDataMessage rsp = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(rsp.txnId == 0x0000ABCDU);
        CHECK(rsp.result == SuppDataResult::SUCCESS);
        CHECK(drainTSBKs(*harness.m_control).empty());
    }

    SECTION("Delivered_At_Another_Site") {
        // the same alarm sent by another site's host: the group has a talkgroup here, so the site takes it
        SuppDataMessage other = req;
        other.txnId = 0x0000BEEFU;
        other.tagRfss = { 0xBB800U, 0x001U, 2U };
        other.targetRole = SuppDataRole::CALLED_SERVING;
        injectSd(harness, other);
        const SuppDataMessage rsp = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(rsp.txnId == 0x0000BEEFU);
        CHECK(rsp.result == SuppDataResult::SUCCESS);
        CHECK(rsp.destGroup == GROUP_HOMED_ELSEWHERE);
        CHECK(drainTSBKs(*harness.m_control).empty());

        // a group with no talkgroup here is not delivered
        other.txnId = 0x0000BEF0U;
        other.destGroup = { 0xBB800U, 0x003U, 0x0101U };
        injectSd(harness, other);
        CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_UNSUCCESSFUL_FWD);
    }

    SECTION("Cancellation_Sent_Too") {
        buildEmergencyAlarmCancel(9000000U, 600U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        const SuppDataMessage cancel = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
        CHECK(cancel.function == SuppDataFunction::EMERG_ALARM_CANCEL);
        CHECK(cancel.destGroup == GROUP_HOMED_ELSEWHERE);
        CHECK(cancel.paramLen == 0U);
        CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::IOSP_ACK_RSP) != nullptr);
        CHECK(harness.network()->tsduWrites().back().lco == TSBKO::ISP_CAN_SRV_REQ);
        CHECK(harness.network()->tsduWrites().back().controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_ISP));
        CHECK(harness.network()->tsduWrites().back().blockSrcId == 2001U);
    }

    SECTION("Group_Emergency_Cancellation_Sent_Without_A_Trunking_Block") {
        const uint32_t tsduAtCancel = harness.network()->tsduWriteCount();
        buildGroupEmergencyCancel(9000000U, 600U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        const SuppDataMessage cancel = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
        CHECK(cancel.function == SuppDataFunction::GROUP_EMERG_CANCEL);
        CHECK(cancel.targetRole == SuppDataRole::CALLING_SERVING);
        CHECK(cancel.source == SUID{ 0xBB800U, 0x002U, 2001U });
        CHECK(cancel.destGroup == GROUP_HOMED_ELSEWHERE);
        CHECK(cancel.paramLen == 0U);

        // acknowledged for the group voice service (TIA-102.AABD-B 11.3.4.1(b)); no block reaches the network
        const std::vector<std::vector<uint8_t>> acks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* gack = findTSBK(acks, TSBKO::IOSP_ACK_RSP);
        REQUIRE(gack != nullptr);
        CHECK(((*gack)[2U] & 0xC0U) == 0xC0U);                                     // AIV 1, EX 1: the roamer by its home identity
        CHECK(((*gack)[2U] & 0x3FU) == TSBKO::IOSP_GRP_VCH);
        CHECK(getUint24(gack->data(), 3U) == 0xBB8000U); // WACN ID $BB800, System ID $002
        CHECK((*gack)[6U] == 0x02U);
        CHECK(getUint24(gack->data(), 7U) == 2001U);
        CHECK(harness.network()->tsduWriteCount() == tsduAtCancel);

        // the result only reports delivery
        answerSd(harness, cancel, SuppDataResult::SDE_NULL_TARGET);
        CHECK(drainTSBKs(*harness.m_control).empty());
    }

    SECTION("Group_Emergency_Cancellation_Delivered_At_Another_Site_Airs_Nothing") {
        SuppDataMessage other = req;
        other.function = SuppDataFunction::GROUP_EMERG_CANCEL;
        other.paramLen = 0U;
        other.txnId = 0x0000BEF1U;
        other.tagRfss = { 0xBB800U, 0x001U, 2U };
        other.targetRole = SuppDataRole::CALLED_SERVING;
        injectSd(harness, other);
        CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
        CHECK(drainTSBKs(*harness.m_control).empty());
    }
}

TEST_CASE("P25 emergency alarm from an own unit on an own talkgroup keeps the local path", "[p25][host][roaming][sd][emergency]")
{
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    buildGroupAffRequest(1001U, 0x001U, 2001U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    drainTSBKs(*harness.m_control);
    const uint32_t tsduBefore = harness.network()->tsduWriteCount();

    buildEmergencyAlarmRequest(1001U, 2001U, 0x00U, 0x00U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::IOSP_ACK_RSP) != nullptr);
    CHECK(harness.network()->tsduWriteCount() == tsduBefore + 1U);
    CHECK(harness.network()->lastTSDULCO() == TSBKO::ISP_EMERG_ALRM_REQ);
    CHECK(harness.network()->lastTSDUControlByte() == network::NET_CTRL_ISP);
    CHECK(harness.network()->tsduWrites().back().srcId == 1001U);
    CHECK(harness.network()->tsduWrites().back().dstId == 2001U);
    CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_REQ).empty());
}

TEST_CASE("P25 group emergency cancellation from an own unit on an own talkgroup is acknowledged locally and told to the group home",
    "[p25][host][roaming][sd][emergency]")
{
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    buildGroupAffRequest(1001U, 0x001U, 2001U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    drainTSBKs(*harness.m_control);
    const uint32_t tsduBefore = harness.network()->tsduWriteCount();

    buildGroupEmergencyCancel(1001U, 2001U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));

    // the local path acknowledges it once, for the group voice service (the immediate queue airs one block twice)
    const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
    std::vector<std::vector<uint8_t>> acks;
    for (const std::vector<uint8_t>& tsbk : tsbks) {
        if ((tsbk[0U] & 0x3FU) == TSBKO::IOSP_ACK_RSP)
            acks.push_back(tsbk);
    }
    REQUIRE_FALSE(acks.empty());
    CHECK((acks[0U][2U] & 0x3FU) == TSBKO::IOSP_GRP_VCH);
    for (const std::vector<uint8_t>& ack : acks) {
        CHECK(ack == acks[0U]);
    }
    CHECK(harness.network()->tsduWriteCount() == tsduBefore);

    // and the FNE, the group home, is told so it can tell the serving systems of the group (BACA-B-1 6.6.8.2)
    const network::roaming::SuppDataMessage cancel = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
    CHECK(cancel.function == network::roaming::SuppDataFunction::GROUP_EMERG_CANCEL);
    CHECK(cancel.source == network::roaming::SUID{ 0xBB800U, 0x001U, 1001U });
    CHECK(cancel.destGroup == network::roaming::SGID{ 0xBB800U, 0x001U, 2001U });

    // its answer airs nothing
    answerSd(harness, cancel, network::roaming::SuppDataResult::SDE_NULL_TARGET);
    CHECK(drainTSBKs(*harness.m_control).empty());

    // a cancellation of a service other than group voice or the alarm is not one
    raw[2U] = 0x80U | TSBKO::IOSP_UU_VCH;
    edac::CRC::addCCITT162(raw, P25_TSBK_LENGTH_BYTES);
    const size_t before = sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_REQ).size();
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_REQ).size() == before);
}

TEST_CASE("P25 group emergency cancellation without P25 roaming keeps only the local path", "[p25][host][roaming][sd][emergency]")
{
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    harness.network()->activateForTest();
    prepareRoaming(harness, true, {}, 9000010U, false);
    REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    buildGroupAffRequest(1001U, 0x001U, 2001U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    drainTSBKs(*harness.m_control);
    const uint32_t tsduBefore = harness.network()->tsduWriteCount();

    buildGroupEmergencyCancel(1001U, 2001U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::IOSP_ACK_RSP) != nullptr);
    CHECK(harness.network()->tsduWriteCount() == tsduBefore);
    CHECK(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_REQ).empty());
}

TEST_CASE("P25 host without control reports its mapped groups homed elsewhere to the FNE", "[p25][host][roaming][group][hostgroup][conventional]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    harness.network()->activateForTest();
    harness.network()->activateRoamingForTest(0xBB800U, 0x001U);
    HostTestHooks::p25SetSiteData(*harness.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
    yaml::Node root;
    REQUIRE(yaml::Parse(root, std::string("roamingGroupMap:\n  - BB800.002.01F4=600\n  - BB800.003.0010=700\n")));
    const SGID other = { 0xBB800U, 0x003U, 0x0010U };

    auto reports = [&]() {
        std::vector<std::vector<uint8_t>> out;
        for (const auto& write : harness.network()->roamingWrites()) {
            if (write.subFunc == network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) {
                out.push_back(write.data);
            }
        }
        return out;
    };

    SECTION("Reports_At_Login_On_The_Refresh_Cadence_And_After_The_Link_Returns") {
        REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, {}, 9000000U, 9000010U, false));
        REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], false));
        HostTestHooks::p25UpdateRoamingGroupInterest(*harness.m_control);

        HostTestHooks::p25ClockU2U(*harness.m_control, 1U);
        std::vector<std::vector<uint8_t>> sent = reports();
        REQUIRE(sent.size() == 2U);

        // each group is reported under its own identity: SUID bytes 13 - 20 are the group's WACN ID, System ID and
        //  Group ID as Unit ID
        bool seen600 = false, seen700 = false;
        for (const std::vector<uint8_t>& data : sent) {
            REQUIRE(data.size() == 21U);
            RoamingMessage msg;
            REQUIRE(P25Roaming::decode(network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, data.data(), (uint32_t)data.size(), msg) == RoamDecode::OK);
            if (msg.sgid == GROUP_HOMED_ELSEWHERE) {
                seen600 = true;
                const std::vector<uint8_t> suid = { 0x0BU, 0xB8U, 0x00U, 0x00U, 0x02U, 0x00U, 0x01U, 0xF4U };
                CHECK(std::vector<uint8_t>(data.begin() + 13U, data.end()) == suid);
            }
            else if (msg.sgid == other) {
                seen700 = true;
                const std::vector<uint8_t> suid = { 0x0BU, 0xB8U, 0x00U, 0x00U, 0x03U, 0x00U, 0x00U, 0x10U };
                CHECK(std::vector<uint8_t>(data.begin() + 13U, data.end()) == suid);
            }
        }
        CHECK(seen600);
        CHECK(seen700);

        // an answer for a group held this way changes nothing; the map still names the group
        answerGroup(harness, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, RoamGroupStatus::REJECTED);
        uint32_t wgid = 0U;
        CHECK(HostTestHooks::p25RoamingGroupHeld(*harness.m_control, GROUP_HOMED_ELSEWHERE, wgid));
        CHECK(wgid == 600U);

        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_HOST_GRP_REFRESH_MS - 1U);
        CHECK(reports().size() == 2U);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1U);
        CHECK(reports().size() == 4U);

        // the FNE drops a host's reports with its link; they are sent again as soon as it returns
        harness.network()->deactivateRoamingForTest();
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_HOST_GRP_REFRESH_MS);
        CHECK(reports().size() == 4U);
        harness.network()->activateRoamingForTest(0xBB800U, 0x001U);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1U);
        CHECK(reports().size() == 6U);
    }

    SECTION("A_Control_Channel_Reports_Only_Affiliated_Units") {
        REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, {}, 9000000U, 9000010U, true));
        REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], false));
        HostTestHooks::p25UpdateRoamingGroupInterest(*harness.m_control);
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_HOST_GRP_REFRESH_MS);
        CHECK(reports().empty());
    }

    SECTION("Without_allowRoaming_Nothing_Is_Reported") {
        REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, false, {}, 9000000U, 9000010U, false));
        REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], false));
        HostTestHooks::p25UpdateRoamingGroupInterest(*harness.m_control);
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_HOST_GRP_REFRESH_MS);
        CHECK(reports().empty());
    }
}

TEST_CASE("P25 host without allowRoaming handles groups homed elsewhere as it always did", "[p25][host][roaming][group]")
{
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    harness.network()->activateForTest();
    prepareRoaming(harness, false, {});
    yaml::Node root;
    REQUIRE(yaml::Parse(root, std::string("roamingGroupMap:\n  - BB800.002.01F4=600\n")));
    REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], true));
    harness.network()->setMasterP25CapableForTest(true);

    SECTION("Extended_Group_Affiliation_Is_Served_On_The_Same_Numbered_Talkgroup") {
        // neither the map nor the strict refusal applies; the base single block response accepts the request
        REQUIRE(registerUnit(harness, 0xBB800U, 0x001U, 1001U) == 1001U);
        drainTSBKs(*harness.m_control);
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildExtendedGroupAffRequest(1001U, 0xBB800U, 0x002U, 0x01F4U)));
        CHECK(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 0x01F4U));
        CHECK_FALSE(HostTestHooks::p25IsGroupAff(*harness.m_control, 1001U, 600U));
        CHECK(harness.network()->roamingWrites().empty());

        std::vector<std::vector<uint8_t>> tsbks;
        std::vector<ExtGroupAffRsp> rsps;
        drainFrames(*harness.m_control, tsbks, rsps);
        CHECK(rsps.empty());
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, TSBKO::IOSP_GRP_AFF);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == ResponseCode::ACCEPT);
    }

    SECTION("Mapped_Talkgroup_Keeps_Its_Plain_Name") {
        p25::lc::LC lc;
        lc.setLCO(LCO::GROUP);
        lc.setGroup(true);
        lc.setSrcId(1001U);
        lc.setDstId(600U);
        HostTestHooks::p25WriteVoiceNetwork(*harness.m_control, lc);
        CHECK(harness.network()->lastVoiceControlByte() == 0x00U);
        CHECK(harness.network()->lastVoiceLC().getDstId() == 600U);

        uint32_t wgid = 0U;
        CHECK_FALSE(HostTestHooks::p25RoamingGroupHeld(*harness.m_control, GROUP_HOMED_ELSEWHERE, wgid));
        CHECK_FALSE(HostTestHooks::p25ResolveRoamingGroup(*harness.m_control, 0xBB800U, 0x002U, 0x01F4U, wgid));
    }
}

TEST_CASE("P25 emergency alarm from a roamer on an own talkgroup is acknowledged, shown by the trunking block and sent as supplementary data",
    "[p25][host][roaming][sd][emergency]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);
    const uint32_t tsduBefore = harness.network()->tsduWriteCount();

    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    buildEmergencyAlarmRequest(9000000U, 2001U, 0x00U, 0x01U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));

    // acknowledged on air as before, naming the roamer by its home identity (AIV 1, EX 1)
    const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
    const std::vector<uint8_t>* ack = findTSBK(tsbks, TSBKO::IOSP_ACK_RSP);
    REQUIRE(ack != nullptr);
    CHECK(((*ack)[2U] & 0xC0U) == 0xC0U);
    CHECK(((*ack)[2U] & 0x3FU) == TSBKO::ISP_EMERG_ALRM_REQ);
    CHECK(getUint24(ack->data(), 3U) == 0xBB8000U); // WACN ID $BB800, System ID $002
    CHECK((*ack)[6U] == 0x02U);
    CHECK(getUint24(ack->data(), 7U) == 2001U);

    // the trunking block reaches the FNE once, naming the roamer by its home identity
    REQUIRE(harness.network()->tsduWriteCount() == tsduBefore + 1U);
    const auto& block = harness.network()->tsduWrites().back();
    CHECK(block.lco == TSBKO::ISP_EMERG_ALRM_REQ);
    CHECK(block.controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_ISP));
    CHECK(block.srcId == 2001U);
    CHECK(block.netId == 0xBB800U);
    CHECK(block.sysId == 0x002U);
    CHECK(block.dstId == 2001U);
    CHECK(block.blockSrcId == 2001U);

    // and the supplementary data request carries it to the other systems
    REQUIRE(sdWrites(harness, network::NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
    const SuppDataMessage req = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
    CHECK(req.function == SuppDataFunction::EMERG_ALARM);
    CHECK(req.source == SUID{ 0xBB800U, 0x002U, 2001U });
    CHECK(req.destGroup == SGID{ 0xBB800U, 0x001U, 2001U });
    REQUIRE(req.paramLen == 2U);
    CHECK(req.params[1U] == 0x01U);

    SECTION("Own_Request_Returned_Is_Answered_And_Not_Shown_Again") {
        SuppDataMessage back = req;
        back.txnId = 0x0000ABCEU;
        back.targetRole = SuppDataRole::CALLED_SERVING;
        injectSd(harness, back);
        CHECK(lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
        CHECK(harness.network()->tsduWriteCount() == tsduBefore + 1U);
        CHECK(drainTSBKs(*harness.m_control).empty());
    }

    SECTION("Alarm_Shown_By_The_FNE_Is_Not_Aired") {
        // the block an FNE shows for an alarm raised in another system; a control channel does not repeat it
        buildEmergencyAlarmRequest(2001U, 2001U, 0x00U, 0x01U, raw);
        p25::lc::LC lc;
        lc.setLCO(TSBKO::ISP_EMERG_ALRM_REQ);
        lc.setSrcId(2001U);
        lc.setDstId(2001U);
        lc.setNetId(0xBB800U);
        lc.setSysId(0x002U);
        harness.network()->queueTSDU(lc, raw, network::NET_CTRL_SRC_SUID | network::NET_CTRL_ISP);
        HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        CHECK(drainTSBKs(*harness.m_control).empty());
        CHECK(harness.network()->tsduWriteCount() == tsduBefore + 1U);
    }
}

TEST_CASE("P25 emergency alarm from an own unit on a group homed elsewhere is shown by the trunking block and sent as supplementary data",
    "[p25][host][roaming][sd][emergency]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareGroupMobility(harness);
    harness.network()->setMasterP25CapableForTest(true);
    acceptHomedElsewhere(harness, GroupServiceProfile());
    const uint32_t tsduBefore = harness.network()->tsduWriteCount();

    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    buildEmergencyAlarmRequest(1001U, 600U, 0x00U, 0x00U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    CHECK(findTSBK(drainTSBKs(*harness.m_control), TSBKO::IOSP_ACK_RSP) != nullptr);

    // the block names the talkgroup the group is served on here; the FNE keeps it off other systems' links
    REQUIRE(harness.network()->tsduWriteCount() == tsduBefore + 1U);
    const auto& block = harness.network()->tsduWrites().back();
    CHECK(block.lco == TSBKO::ISP_EMERG_ALRM_REQ);
    CHECK(block.controlByte == network::NET_CTRL_ISP);
    CHECK(block.srcId == 1001U);
    CHECK(block.dstId == 600U);

    const SuppDataMessage req = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
    CHECK(req.function == SuppDataFunction::EMERG_ALARM);
    CHECK(req.source == SUID{ 0xBB800U, 0x001U, 1001U });
    CHECK(req.destGroup == GROUP_HOMED_ELSEWHERE);
}

TEST_CASE("P25 host without control treats an emergency alarm shown for a mapped group homed elsewhere as one on its mapped talkgroup",
    "[p25][host][roaming][sd][emergency][conventional]")
{
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    harness.network()->activateForTest();
    HostTestHooks::p25SetSiteData(*harness.m_control, p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
    REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, {}, 9000000U, 9000010U, false));
    yaml::Node root;
    REQUIRE(yaml::Parse(root, std::string("roamingGroupMap:\n  - BB800.002.01F4=600\n")));
    REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*harness.m_control, root["roamingGroupMap"], true));
    harness.network()->setMasterP25CapableForTest(true);

    // the inbound block an FNE writes to its host peers for an alarm; returns what the host airs
    auto deliver = [](P25HostHarness& host, uint32_t srcId, uint16_t groupId, uint32_t netId, uint32_t sysId, uint8_t flags) {
        uint8_t raw[P25_TSBK_LENGTH_BYTES];
        buildEmergencyAlarmRequest(srcId, groupId, 0x00U, 0x01U, raw);
        p25::lc::LC lc;
        lc.setLCO(TSBKO::ISP_EMERG_ALRM_REQ);
        lc.setSrcId(srcId);
        lc.setDstId(groupId);
        lc.setNetId(netId);
        lc.setSysId(sysId);
        host.network()->queueTSDU(lc, raw, flags | network::NET_CTRL_ISP);
        HostTestHooks::p25ProcessNetworkQueue(*host.m_control);
        return drainTSBKs(*host.m_control);
    };

    // an own unit's alarm on local talkgroup 600, as aired for it today
    uint8_t expected[P25_TSBK_LENGTH_BYTES];
    buildEmergencyAlarmRequest(1001U, 600U, 0x00U, 0x01U, expected);
    const std::vector<uint8_t> local(expected, expected + P25_TSBK_LENGTH_BYTES);

    SECTION("Own_Unit_On_The_Mapped_Group_Is_Aired_As_On_The_Local_Talkgroup") {
        const std::vector<std::vector<uint8_t>> own = deliver(harness, 1001U, 600U, 0U, 0U, 0U);
        REQUIRE(own.size() == 1U);
        CHECK(own[0U] == local);

        const std::vector<std::vector<uint8_t>> mapped = deliver(harness, 1001U, 0x01F4U, 0xBB800U, 0x002U,
            network::NET_CTRL_DST_SUID);
        REQUIRE(mapped.size() == 1U);
        CHECK(mapped[0U] == local);
    }

    SECTION("Roamer_Is_Not_Aired_On_The_Mapped_Group_As_On_The_Local_Talkgroup") {
        // a roamer has no address at this site, so its alarm is never placed on air
        CHECK(deliver(harness, 2001U, 600U, 0xBB800U, 0x002U, network::NET_CTRL_SRC_SUID).empty());
        CHECK(deliver(harness, 2001U, 0x01F4U, 0xBB800U, 0x002U, network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID).empty());
    }

    SECTION("Unmapped_Group_Or_Source_Without_Address_Is_Not_Aired") {
        // on a strict site an unmapped group is not shown as the same-numbered local talkgroup
        CHECK(deliver(harness, 1001U, 700U, 0xBB800U, 0x002U, network::NET_CTRL_DST_SUID).empty());

        // a source of a third system is Unit ID 0
        CHECK(deliver(harness, 0U, 0x01F4U, 0xBB800U, 0x002U, network::NET_CTRL_DST_SUID).empty());
    }

    SECTION("Control_Channel_Does_Not_Air_It") {
        P25HostHarness cc(true, true, 0U, 1U, false, false, true);
        prepareGroupMobility(cc);
        cc.network()->setMasterP25CapableForTest(true);
        acceptHomedElsewhere(cc, network::roaming::GroupServiceProfile());
        drainTSBKs(*cc.m_control);
        const uint32_t tsduBefore = cc.network()->tsduWriteCount();

        CHECK(deliver(cc, 1001U, 0x01F4U, 0xBB800U, 0x002U, network::NET_CTRL_DST_SUID).empty());
        CHECK(deliver(cc, 2001U, 0x01F4U, 0xBB800U, 0x002U, network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID).empty());
        CHECK(cc.network()->tsduWriteCount() == tsduBefore);
    }
}

TEST_CASE("P25 host answers a ROAMING request of an unknown version from every receiver and drops a response", "[p25][host][roaming][version]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);
    harness.network()->activateUnitCallForTest();

    // a request names its transaction at bytes 2 - 5 of the common header; version 2 is not implemented
    const std::vector<uint8_t> header = { 0x02U, 0x08U, 0x00U, 0x00U, 0x00U, 0x42U };
    const uint8_t requests[] = {
        network::NET_SUBFUNC::ROAM_HOME_DEREG,      // serving client
        network::NET_SUBFUNC::ROAM_QUERY,           // serving client
        network::NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL,// host group client
        network::NET_SUBFUNC::ROAM_CALL_SETUP,      // unit call control
        network::NET_SUBFUNC::ROAM_CALL_RELEASE,    // unit call control
        network::NET_SUBFUNC::ROAM_SD_REQ,          // supplementary data control
        network::NET_SUBFUNC::ROAM_SD_INTEREST_REG, // supplementary data control
    };
    for (const uint8_t subFunc : requests) {
        INFO("request $" << std::hex << (uint32_t)subFunc);
        const size_t before = harness.network()->roamingWrites().size();
        harness.network()->injectRoamingForTest(subFunc, header);

        // exactly one answer, in the implemented version, naming the request
        const auto& writes = harness.network()->roamingWrites();
        REQUIRE(writes.size() == before + 1U);
        CHECK(writes.back().subFunc == network::NET_SUBFUNC::ROAM_GEN_RSP);
        CHECK(writes.back().data == std::vector<uint8_t>({ 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x42U, subFunc, 0x1CU }));
    }

    // a response of an unknown version is dropped by whichever receiver it is routed to
    const uint8_t responses[] = {
        network::NET_SUBFUNC::ROAM_SERVING_REG_RSP,
        network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP,
        network::NET_SUBFUNC::ROAM_HOST_GRP_STATUS,
        network::NET_SUBFUNC::ROAM_CALL_RESULT,
        network::NET_SUBFUNC::ROAM_SD_RSP,
        network::NET_SUBFUNC::ROAM_GEN_RSP,
    };
    for (const uint8_t subFunc : responses) {
        INFO("response $" << std::hex << (uint32_t)subFunc);
        const size_t before = harness.network()->roamingWrites().size();
        harness.network()->injectRoamingForTest(subFunc, header);
        CHECK(harness.network()->roamingWrites().size() == before);
    }
}

TEST_CASE("P25 host encodes its ROAMING messages in the version the FNE link negotiated", "[p25][host][roaming][version]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;

    SECTION("Standalone_Host") {
        P25HostHarness harness(true, false);
        CHECK(HostTestHooks::p25RoamingVersion(*harness.m_control) == ROAM_VERSION);
    }

    SECTION("Negotiated_Version") {
        P25HostHarness harness(true, true, 0U, 1U, false, false, true);
        prepareSuppData(harness);
        CHECK(HostTestHooks::p25RoamingVersion(*harness.m_control) == 1U);

        // a version the master reports that this build does not implement is never used to encode
        for (const uint8_t version : { 0x00U, 0x05U }) {
            harness.network()->setMasterP25VersionForTest(version);
            CHECK(HostTestHooks::p25RoamingVersion(*harness.m_control) == ROAM_VERSION);
        }

        harness.network()->setMasterP25VersionForTest(1U);
        CHECK(HostTestHooks::p25RoamingVersion(*harness.m_control) == 1U);

        // the messages the host sent while registering its roamer carry it, byte for byte as before
        const auto& writes = harness.network()->roamingWrites();
        REQUIRE_FALSE(writes.empty());
        for (const auto& write : writes) {
            INFO("subFunc $" << std::hex << (uint32_t)write.subFunc);
            CHECK(write.data[0U] == 1U);
        }
    }
}

/**
 * @brief Gets every captured ROAMING write of a sub-function, as encoded.
 * @param harness Harness.
 * @param subFunc ROAMING sub-function.
 * @returns std::vector<std::vector<uint8_t>> Message bytes, in write order.
 */
static std::vector<std::vector<uint8_t>> roamingWritesOf(P25HostHarness& harness, uint8_t subFunc)
{
    std::vector<std::vector<uint8_t>> out;
    for (const auto& write : harness.network()->roamingWrites()) {
        if (write.subFunc == subFunc) {
            out.push_back(write.data);
        }
    }

    return out;
}

/**
 * @brief Runs the host's roaming clocks in 100 ms steps.
 * @param harness Harness.
 * @param ms Milliseconds to advance.
 */
static void clockRoamingSteps(P25HostHarness& harness, uint32_t ms)
{
    for (uint32_t t = 0U; t < ms; t += 100U) {
        HostTestHooks::p25ClockU2U(*harness.m_control, 100U);
    }
}

TEST_CASE("P25 host retransmits unit call control messages until they are answered or acknowledged", "[p25][host][roaming][u2u][unitcall][retransmit]")
{
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareUnitCall(harness);
    const uint32_t roamer = registerRoamerOf(harness, 0x002U, 1002U);
    drainTSBKs(*harness.m_control);
    const SUID own = { 0xBB800U, 0x001U, 1001U };
    const SUID far = { 0xBB800U, 0x003U, 3000U };
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];

    SECTION("Calling_Setup_Until_A_Provisional_Answer") {
        buildUUVchRequest(roamer, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        drainTSBKs(*harness.m_control);
        REQUIRE(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP).size() == 1U);
        const CallMessage setup = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP);

        // the same bytes after T1, then at doubling intervals
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_RETRANSMIT_T1_MS - 1U);
        CHECK(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP).size() == 1U);
        HostTestHooks::p25ClockU2U(*harness.m_control, 1U);
        std::vector<std::vector<uint8_t>> setups = roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP);
        REQUIRE(setups.size() == 2U);
        CHECK(setups[1U] == setups[0U]);
        HostTestHooks::p25ClockU2U(*harness.m_control, 2U * ROAM_RETRANSMIT_T1_MS);
        CHECK(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP).size() == 3U);

        // a provisional answer ends the retransmission
        CallMessage progress = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_PROGRESS);
        progress.progress = CallProgress::RINGING;
        injectCall(harness, progress);
        clockRoamingSteps(harness, 20000U);
        CHECK(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP).size() == 3U);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);
    }

    SECTION("Calling_Setup_Every_Copy_Lost_Times_Out_As_Before") {
        buildUUVchRequest(roamer, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        drainTSBKs(*harness.m_control);

        // copies at 0.5, 1.5, 3.5, 7.5, 15.5 and 31.5 s inside the unchanged call setup timer
        clockRoamingSteps(harness, ROAM_CALL_SETUP_TIMEOUT_MS - 100U);
        CHECK(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP).size() == 7U);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);
        clockRoamingSteps(harness, 1100U);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
        CHECK(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP).size() == 7U);
    }

    SECTION("Called_Serving_Success_Until_Confirmed_And_A_Repeated_Setup_Is_Answered_Again") {
        const CallMessage setup = calledServingSetup(far, own, true);
        injectCall(harness, setup);
        REQUIRE(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).size() == 1U);

        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_RETRANSMIT_T1_MS);
        std::vector<std::vector<uint8_t>> results = roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        REQUIRE(results.size() == 2U);
        CHECK(results[1U] == results[0U]);

        // the FNE's copy of the setup gets the success again and makes no second call
        injectCall(harness, setup);
        CHECK(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).size() == 3U);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);

        CallMessage confirm = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_CONFIRM);
        confirm.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        injectCall(harness, confirm);
        drainTSBKs(*harness.m_control);
        clockRoamingSteps(harness, 10000U);
        CHECK(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).size() == 3U);
    }

    SECTION("Release_Is_Acknowledged_Every_Copy_And_A_Copy_Changes_Nothing") {
        const CallMessage setup = calledServingSetup(far, own, true);
        injectCall(harness, setup);

        // the FNE's release, and a copy of it, end the call once; each copy gets the same acknowledgement, its own octets
        CallMessage release = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        release.direction = CallReleaseDir::TOWARD_CALLED;
        release.reason = CallReleaseReason::NORMAL;
        uint8_t encoded[MSG_ROAM_CALL_MAX_LEN];
        const uint32_t len = P25RoamingCall::encode(release, encoded, sizeof(encoded));
        REQUIRE(len == MSG_ROAM_CALL_RELEASE_LEN);
        const std::vector<uint8_t> releaseBytes(encoded, encoded + len);

        injectCall(harness, release);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
        std::vector<std::vector<uint8_t>> acks = roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE_ACK);
        REQUIRE(acks.size() == 1U);
        CHECK(acks[0U] == releaseBytes);
        const size_t writes = harness.network()->roamingWrites().size();
        injectCall(harness, release);
        acks = roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE_ACK);
        REQUIRE(acks.size() == 2U);
        CHECK(acks[1U] == releaseBytes);
        CHECK(harness.network()->roamingWrites().size() == writes + 1U);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).empty());

        // a retransmission of the setup of the ended call is not a new call
        injectCall(harness, setup);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
        CHECK(harness.network()->roamingWrites().size() == writes + 1U);
    }

    SECTION("Release_For_A_Call_Not_Held_Is_Acknowledged") {
        CallMessage release = onSegment(calledServingSetup(far, own, true, 0x00000077U), network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        release.direction = CallReleaseDir::TOWARD_CALLING;
        release.reason = CallReleaseReason::NO_RESPONSE;
        const size_t before = harness.network()->roamingWrites().size();
        injectCall(harness, release);
        const CallMessage ack = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE_ACK);
        CHECK(ack.segmentId == release.segmentId);
        CHECK(ack.callId == release.callId);
        CHECK(ack.direction == release.direction);
        CHECK(ack.reason == release.reason);
        CHECK(harness.network()->roamingWrites().size() == before + 1U);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Own_Release_Retransmitted_Until_Acknowledged") {
        buildUUVchRequest(roamer, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        REQUIRE(HostTestHooks::p25UnitCall(*harness.m_control)->processCancel(roamer));
        REQUIRE(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 1U);

        // the first copy is lost: the same bytes after T1
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_RETRANSMIT_T1_MS);
        std::vector<std::vector<uint8_t>> releases = roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        REQUIRE(releases.size() == 2U);
        CHECK(releases[1U] == releases[0U]);

        // an acknowledgement of another release changes nothing
        CallMessage ack = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        ack.subFunc = network::NET_SUBFUNC::ROAM_CALL_RELEASE_ACK;
        CallMessage other = ack;
        other.reason = CallReleaseReason::POLICY;
        injectCall(harness, other);
        HostTestHooks::p25ClockU2U(*harness.m_control, 2U * ROAM_RETRANSMIT_T1_MS);
        REQUIRE(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 3U);

        // the acknowledgement of this release stops it; a copy of the acknowledgement changes nothing
        injectCall(harness, ack);
        injectCall(harness, ack);
        clockRoamingSteps(harness, 2U * ROAM_DEFAULT_HOME_TIMEOUT_MS);
        CHECK(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 3U);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Own_Release_Never_Acknowledged_Ends_As_Before") {
        // an FNE of the previous revision never acknowledges: copies at 0.5, 1.5 and 3.5 s, then no more
        buildUUVchRequest(roamer, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        REQUIRE(HostTestHooks::p25UnitCall(*harness.m_control)->processCancel(roamer));
        REQUIRE(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 1U);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
        clockRoamingSteps(harness, 2U * ROAM_DEFAULT_HOME_TIMEOUT_MS);
        const std::vector<std::vector<uint8_t>> releases = roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE);
        CHECK(releases.size() == 4U);
        for (const std::vector<uint8_t>& copy : releases) {
            CHECK(copy == releases[0U]);
        }
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Failure_After_A_Provisional_Answer_Retransmitted_Until_Confirmed") {
        const CallMessage setup = calledServingSetup(far, own, false);
        injectCall(harness, setup);
        buildUUAnswerResponse(1001U, 0U, p25::defines::ResponseCode::ANS_WAIT, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        REQUIRE(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_PROGRESS).size() == 1U);
        buildUUAnswerResponse(1001U, 0U, p25::defines::ResponseCode::ANS_DENY, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        REQUIRE(lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::VCE_CALLED_SU_REFUSE_CALL);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);

        // the failure is lost: the same bytes after T1
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_RETRANSMIT_T1_MS);
        std::vector<std::vector<uint8_t>> results = roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        REQUIRE(results.size() == 2U);
        CHECK(results[1U] == results[0U]);

        // a confirm of another segment changes nothing; the FNE's confirm of this failure stops it
        CallMessage confirm = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_CONFIRM);
        CallMessage other = confirm;
        other.segmentId = setup.segmentId + 1U;
        injectCall(harness, other);
        HostTestHooks::p25ClockU2U(*harness.m_control, 2U * ROAM_RETRANSMIT_T1_MS);
        REQUIRE(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).size() == 3U);
        injectCall(harness, confirm);
        clockRoamingSteps(harness, 2U * ROAM_DEFAULT_HOME_TIMEOUT_MS);
        CHECK(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).size() == 3U);
        CHECK(callWrites(harness, network::NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
    }

    SECTION("Failure_After_A_Provisional_Answer_Never_Confirmed_Ends_As_Before") {
        const CallMessage setup = calledServingSetup(far, own, false);
        injectCall(harness, setup);
        buildUUAnswerResponse(1001U, 0U, p25::defines::ResponseCode::ANS_WAIT, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        buildUUAnswerResponse(1001U, 0U, p25::defines::ResponseCode::ANS_DENY, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        clockRoamingSteps(harness, 2U * ROAM_DEFAULT_HOME_TIMEOUT_MS);
        CHECK(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT).size() == 4U);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);
    }

    SECTION("Calling_Serving_Confirms_Every_Copy_Of_A_Failure_The_Same") {
        buildUUVchRequest(roamer, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        const CallMessage setup = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP);
        CallMessage progress = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_PROGRESS);
        progress.progress = CallProgress::RINGING;
        injectCall(harness, progress);
        CallMessage failed = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        failed.result = CallResult::VCE_CALLED_SU_REFUSE_CALL;
        injectCall(harness, failed);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 0U);

        // the confirm names the segment and the call with no flags; the copy gets the same confirm and nothing else
        std::vector<std::vector<uint8_t>> confirms = roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_CONFIRM);
        REQUIRE(confirms.size() == 1U);
        const CallMessage ack = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_CONFIRM);
        CHECK(ack.segmentId == setup.segmentId);
        CHECK(ack.callId == setup.callId);
        CHECK(ack.flags == 0U);
        const size_t writes = harness.network()->roamingWrites().size();
        injectCall(harness, failed);
        confirms = roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_CALL_CONFIRM);
        REQUIRE(confirms.size() == 2U);
        CHECK(confirms[1U] == confirms[0U]);
        CHECK(harness.network()->roamingWrites().size() == writes + 1U);
    }
}

TEST_CASE("P25 host retransmits a supplementary data request until it is answered", "[p25][host][roaming][sd][retransmit]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareSuppData(harness);

    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    buildCallAlertRequest(9000000U, 1001U, raw);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
    const SuppDataMessage req = lastSdWrite(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
    drainTSBKs(*harness.m_control);

    SECTION("Answered_After_A_Copy") {
        HostTestHooks::p25ClockU2U(*harness.m_control, ROAM_RETRANSMIT_T1_MS);
        const std::vector<std::vector<uint8_t>> copies = roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_SD_REQ);
        REQUIRE(copies.size() == 2U);
        CHECK(copies[1U] == copies[0U]);

        // the answer ends the retransmission, and a second copy of the answer is not acted on
        answerSd(harness, req, SuppDataResult::SUCCESS);
        // the destination is a unit of another system, so the acknowledge is aired in its extended format
        CHECK(airedAMBT(*harness.m_control, TSBKO::IOSP_ACK_RSP));
        answerSd(harness, req, SuppDataResult::SUCCESS);
        CHECK_FALSE(airedAMBT(*harness.m_control, TSBKO::IOSP_ACK_RSP));
        clockRoamingSteps(harness, 5000U);
        CHECK(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_SD_REQ).size() == 2U);
    }

    SECTION("Every_Copy_Lost_Times_Out_As_Before") {
        clockRoamingSteps(harness, ROAM_SD_END2END_TIMEOUT_MS + 1500U);
        CHECK(roamingWritesOf(harness, network::NET_SUBFUNC::ROAM_SD_REQ).size() == 4U);
        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
        REQUIRE(deny != nullptr);
        CHECK((*deny)[3U] == ReasonCode::DENY_NO_NET_RSRC_AVAIL);
        CHECK(HostTestHooks::p25SuppDataRequestCount(*harness.m_control) == 0U);
    }
}

/**
 * @brief Drains the air and returns the extended EXT_FNCT commands aired.
 * @param control P25 controller.
 * @returns std::vector<AiredAMBT> Extended EXT_FNCT packets in air order.
 */
static std::vector<AiredAMBT> drainExtFunctionAMBTs(p25::Control& control)
{
    std::vector<std::vector<uint8_t>> tsbks;
    std::vector<AiredAMBT> ambts;
    drainTSBKsAndAMBTs(control, tsbks, ambts);

    std::vector<AiredAMBT> out;
    for (const AiredAMBT& ambt : ambts) {
        if (ambt.header.getAMBTOpcode() == p25::defines::TSBKO::IOSP_EXT_FNCT) {
            out.push_back(ambt);
        }
    }
    return out;
}

TEST_CASE("P25 roaming Confirmed query checks the roamer's presence on air", "[p25][host][roaming][mobility][query]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    const SUID roamer = { 0xBB800U, 0x002U, 1001U };
    prepareMobility(harness);
    p25::RoamingClient* client = HostTestHooks::p25RoamingClient(*harness.m_control);
    REQUIRE(client != nullptr);

    SECTION("Radio_Check_Is_Aired_And_Its_Acknowledgement_Answers_Success") {
        const uint32_t wuid = registerRoamer(harness, 1001U);
        injectHomeRequest(harness, network::NET_SUBFUNC::ROAM_QUERY, roamer, 0x60U, RoamQueryType::CONFIRMED);

        // the extended EXT_FNCT CMD: header LLID the roamer's WUID, octets 8 - 9 and data octets 0 - 1 the source WACN
        //  ID $BB800 and System ID $001, 2 - 3 Radio Check, 4 - 6 the argument, the FNE reserved address $FFFFFD
        const std::vector<AiredAMBT> cmds = drainExtFunctionAMBTs(*harness.m_control);
        REQUIRE(cmds.size() == 1U);
        CHECK(cmds[0U].header.getLLId() == wuid);
        CHECK(cmds[0U].header.getAMBTField8() == 0xBBU);
        CHECK(cmds[0U].header.getAMBTField9() == 0x80U);
        REQUIRE(cmds[0U].data.size() >= 8U);
        CHECK(cmds[0U].data[0U] == 0x00U);
        CHECK(cmds[0U].data[1U] == 0x01U);
        CHECK((((uint32_t)cmds[0U].data[2U] << 8) | cmds[0U].data[3U]) == ExtendedFunctions::CHECK);
        CHECK(getUint24(cmds[0U].data.data(), 4U) == WUID_FNE);

        RoamingMessage rsp = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_QUERY_RSP);
        CHECK(rsp.txnId == 0x60U);
        CHECK(rsp.result == RoamResult::MME_PROCESSING_HOME_QUERY);
        CHECK(client->isPresenceCheck(roamer));

        // the abbreviated EXT_FNCT RSP: argument the FNE address, source the responding WUID
        buildExtFunctionResponse((uint16_t)ExtendedFunctions::CHECK_ACK, WUID_FNE, wuid, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        rsp = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_QUERY_RSP);
        CHECK(rsp.txnId == 0x60U);
        CHECK(rsp.result == RoamResult::SUCCESS);
        CHECK(rsp.interested == 1U);
        CHECK_FALSE(client->isPresenceCheck(roamer));
        CHECK(client->isRoamer(roamer));
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 1U);

        HostTestHooks::p25ClockU2U(*harness.m_control, 5000U);
        CHECK(drainExtFunctionAMBTs(*harness.m_control).empty());
        CHECK(client->isRoamer(roamer));
    }

    SECTION("Extended_Acknowledgement_Answers_Success") {
        const uint32_t wuid = registerRoamer(harness, 1001U);
        injectHomeRequest(harness, network::NET_SUBFUNC::ROAM_QUERY, roamer, 0x61U, RoamQueryType::CONFIRMED);
        drainExtFunctionAMBTs(*harness.m_control);

        // the extended EXT_FNCT RSP: header LLID the responding WUID, octets 8 - 9 and data octets 0 - 1 the WACN ID
        //  and System ID of the unit that sent the command ($BB800.$001), 2 - 3 Radio Check Ack, 4 - 6 its address
        const uint8_t data[8U] = { 0x00U, 0x01U, 0x00U, 0x80U, 0xFFU, 0xFFU, 0xFDU, 0x00U };
        REQUIRE(HostTestHooks::p25ProcessAMBT(*harness.m_control, buildInboundAMBT(TSBKO::IOSP_EXT_FNCT, wuid, 0xBBU, 0x80U, data)));
        const RoamingMessage rsp = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_QUERY_RSP);
        CHECK(rsp.txnId == 0x61U);
        CHECK(rsp.result == RoamResult::SUCCESS);
    }

    SECTION("Silent_Roamer_Is_Answered_Unknown_And_Released_Without_Serving_Deregistration") {
        registerRoamer(harness, 1001U);
        injectHomeRequest(harness, network::NET_SUBFUNC::ROAM_QUERY, roamer, 0x62U, RoamQueryType::CONFIRMED);
        size_t aired = drainExtFunctionAMBTs(*harness.m_control).size();
        for (uint32_t i = 0U; i < 4U; i++) {
            HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
            aired += drainExtFunctionAMBTs(*harness.m_control).size();
        }

        CHECK(aired == p25::ROAM_PRESENCE_CHECK_SENDS);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_QUERY_RSP).result == RoamResult::MME_PROCESSING_HOME_QUERY);

        HostTestHooks::p25ClockU2U(*harness.m_control, 1000U);
        const RoamingMessage rsp = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_QUERY_RSP);
        CHECK(rsp.txnId == 0x62U);
        CHECK(rsp.result == RoamResult::MME_SU_UNKNOWN);
        CHECK(rsp.interested == 0U);
        CHECK_FALSE(client->isRoamer(roamer));
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->count() == 0U);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
        CHECK(drainExtFunctionAMBTs(*harness.m_control).empty());
    }

    SECTION("Radio_Inhibited_Roamer_Is_Checked_And_Answers") {
        // an inhibited SU still acknowledges a Radio Check (TIA-102.AABD-B 13.3.2)
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        answerServingRegistration(harness, RoamResult::SUCCESS, RoamAccess::FULL, ROAM_FLAG_RADIO_INHIBITED);
        drainExtFunctionAMBTs(*harness.m_control);
        uint32_t wuid = 0U;
        const p25::lookups::P25WuidLookup::SUID wsuid = { roamer.netId, roamer.sysId, roamer.unitId };
        REQUIRE(HostTestHooks::p25WuidLookup(*harness.m_control)->findBySuid(wsuid, wuid));

        injectHomeRequest(harness, network::NET_SUBFUNC::ROAM_QUERY, roamer, 0x63U, RoamQueryType::CONFIRMED);
        const std::vector<AiredAMBT> cmds = drainExtFunctionAMBTs(*harness.m_control);
        REQUIRE(cmds.size() == 1U);
        CHECK((((uint32_t)cmds[0U].data[2U] << 8) | cmds[0U].data[3U]) == ExtendedFunctions::CHECK);

        buildExtFunctionResponse((uint16_t)ExtendedFunctions::CHECK_ACK, WUID_FNE, wuid, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_QUERY_RSP).result == RoamResult::SUCCESS);
    }

    SECTION("Registration_Request_During_The_Check_Shows_The_Roamer_Present") {
        registerRoamer(harness, 1001U);
        injectHomeRequest(harness, network::NET_SUBFUNC::ROAM_QUERY, roamer, 0x64U, RoamQueryType::CONFIRMED);
        drainExtFunctionAMBTs(*harness.m_control);

        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        const RoamingMessage rsp = lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_QUERY_RSP);
        CHECK(rsp.txnId == 0x64U);
        CHECK(rsp.result == RoamResult::SUCCESS);
        CHECK_FALSE(client->isPresenceCheck(roamer));
    }

    SECTION("Unit_Not_Held_Is_Unknown_At_Once") {
        injectHomeRequest(harness, network::NET_SUBFUNC::ROAM_QUERY, roamer, 0x65U, RoamQueryType::CONFIRMED);
        CHECK(lastRoamingWrite(harness, network::NET_SUBFUNC::ROAM_QUERY_RSP).result == RoamResult::MME_SU_UNKNOWN);
        CHECK(countRoamingWrites(harness, network::NET_SUBFUNC::ROAM_QUERY_RSP) == 1U);
        CHECK(drainExtFunctionAMBTs(*harness.m_control).empty());
    }
}

TEST_CASE("P25 roamer's group call permission from its home is enforced on air and on its voice", "[p25][host][roaming][group][gcall]")
{
    using namespace network::roaming;
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    std::vector<std::vector<uint8_t>> tsbks;
    std::vector<ExtGroupAffRsp> rsps;
    prepareGroupMobility(harness);

    // registers roamer $BB800.$002.1001 with the given SERVING_REG_RSP flags and affiliates it to local group 500
    auto roamer = [&](uint8_t flags) {
        uint8_t raw[P25_TSBK_LENGTH_BYTES];
        buildUnitRegRequest(0xBB800U, 0x002U, 1001U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        drainTSBKs(*harness.m_control);
        answerServingRegistration(harness, RoamResult::SUCCESS, RoamAccess::FULL, flags);
        drainTSBKs(*harness.m_control);
        const uint32_t wuid = 9000000U;
        abbreviatedGroupAff(harness, wuid, 0x001U, 500U, tsbks, rsps);
        REQUIRE(HostTestHooks::p25IsGroupAff(*harness.m_control, wuid, 500U));
        return wuid;
    };

    SECTION("Non_Emergency_Denied_Emergency_Permitted") {
        // u-gcall 2 (emergency only) arrives as bit 6 of the flags octet
        const uint32_t wuid = roamer(ROAM_FLAG_GROUP_CALL_DENIED);
        p25::RoamingClient::Profile held;
        REQUIRE(HostTestHooks::p25RoamingClient(*harness.m_control)->roamerProfile(SUID{ 0xBB800U, 0x002U, 1001U }, held));
        CHECK(held.groupCall == RoamGroupCall::EMERGENCY);

        // OSP_DENY_RSP: LB 1, P 0, opcode $27 | MFID $00 | AIV 0 (no additional information), service type $00
        //  (GRP_V_REQ) | reason $11 | additional information 0 | target address (the roamer's WUID) $895440; the same
        //  form the access and inhibit checks air
        uint8_t raw[P25_TSBK_LENGTH_BYTES];
        buildGroupVoiceRequest(wuid, 500U, false, false, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
        REQUIRE(deny != nullptr);
        const uint8_t expected[10U] = { 0xA7U, 0x00U, 0x00U, 0x11U, 0x00U, 0x00U, 0x00U, 0x89U, 0x54U, 0x40U };
        for (uint32_t i = 0U; i < 10U; i++) {
            INFO("octet " << i);
            CHECK((*deny)[i] == expected[i]);
        }
        CHECK(edac::CRC::checkCCITT162(deny->data(), P25_TSBK_LENGTH_BYTES));
        CHECK(findTSBK(tsbks, TSBKO::IOSP_GRP_VCH) == nullptr);

        // its ungranted voice takes no self-grant; an emergency talk spurt passes this check
        CHECK(HostTestHooks::p25RFRoamingGrantRequired(*harness.m_control, wuid, 500U, true, false));
        CHECK_FALSE(HostTestHooks::p25RFRoamingGrantRequired(*harness.m_control, wuid, 500U, true, true));

        CHECK(groupVoiceDenyReason(harness, wuid, 500U, true, false) != ReasonCode::DENY_REQ_UNIT_NOT_AUTH);
    }

    SECTION("Emergency_Denied") {
        const uint32_t wuid = roamer(ROAM_FLAG_EMERGENCY_GROUP_CALL_DENIED);
        CHECK(groupVoiceDenyReason(harness, wuid, 500U, true, false) == ReasonCode::DENY_REQ_UNIT_NOT_AUTH);
        CHECK(groupVoiceDenyReason(harness, wuid, 500U, false, false) != ReasonCode::DENY_REQ_UNIT_NOT_AUTH);
        CHECK(HostTestHooks::p25RFRoamingGrantRequired(*harness.m_control, wuid, 500U, true, true));
        CHECK_FALSE(HostTestHooks::p25RFRoamingGrantRequired(*harness.m_control, wuid, 500U, true, false));
    }

    SECTION("Absent_Permission_Changes_Nothing") {
        // no bits (an older home, or u-gcall 3) leave both kinds of group call to the roamer as before
        const uint32_t wuid = roamer(0x00U);
        CHECK(groupVoiceDenyReason(harness, wuid, 500U, false, false) != ReasonCode::DENY_REQ_UNIT_NOT_AUTH);
        CHECK(groupVoiceDenyReason(harness, wuid, 500U, true, false) != ReasonCode::DENY_REQ_UNIT_NOT_AUTH);
        CHECK_FALSE(HostTestHooks::p25RFRoamingGrantRequired(*harness.m_control, wuid, 500U, true, false));
        CHECK_FALSE(HostTestHooks::p25RFRoamingGrantRequired(*harness.m_control, wuid, 500U, true, true));
    }

    SECTION("Unit_To_Unit_Is_Not_Affected") {
        const uint32_t wuid = roamer(ROAM_FLAG_GROUP_CALL_DENIED | ROAM_FLAG_EMERGENCY_GROUP_CALL_DENIED);
        CHECK(groupVoiceDenyReason(harness, wuid, 500U, false, false) == ReasonCode::DENY_REQ_UNIT_NOT_AUTH);
        uint8_t raw[P25_TSBK_LENGTH_BYTES];
        buildUUVchRequest(wuid, 1002U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* deny = findTSBK(tsbks, TSBKO::OSP_DENY_RSP);
        CHECK((deny == nullptr || (*deny)[3U] != ReasonCode::DENY_REQ_UNIT_NOT_AUTH));
    }
}

TEST_CASE("P25 host carries a roaming unit call half duplex whatever the call control states", "[p25][host][roaming][u2u][unitcall][duplex]")
{
    using namespace p25::defines;
    using namespace network::roaming;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, true, 0U, 1U, false, false, true);
    prepareUnitCall(harness);
    const uint32_t roamerA = registerRoamerOf(harness, 0x002U, 1002U);
    REQUIRE(roamerA == 9000000U);
    const SUID own = { 0xBB800U, 0x001U, 1001U };
    const SUID far = { 0xBB800U, 0x003U, 3000U };
    uint8_t raw[P25_TSBK_LENGTH_BYTES];

    SECTION("Calling_Serving_Given_Full_Duplex_Keeps_Half_Duplex") {
        // a calling serving never asks for full duplex (the request's service options carry no duplex bit here)
        buildUUVchRequest(roamerA, 1001U, raw);
        HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw);
        drainTSBKs(*harness.m_control);
        const CallMessage setup = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_SETUP);
        CHECK((setup.flags & ROAM_CALL_FLAG_FULL_DUPLEX) == 0U);

        // a result stating full duplex anyway is carried half duplex: the grant's service options (octet 2) keep the
        //  duplex bit ($20) clear and the confirm does not state it
        CallMessage result = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        result.result = CallResult::SUCCESS;
        result.flags = ROAM_CALL_FLAG_RF_AVAILABLE | ROAM_CALL_FLAG_FULL_DUPLEX;
        result.initialTx = CallInitialTx::CALLING;
        injectCall(harness, result);

        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* grant = findTSBK(tsbks, TSBKO::IOSP_UU_VCH);
        REQUIRE(grant != nullptr);
        CHECK(((*grant)[2U] & 0x20U) == 0U);
        CHECK(getUint24(grant->data(), 7U) == roamerA);
        const CallMessage confirm = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_CONFIRM);
        CHECK((confirm.flags & ROAM_CALL_FLAG_FULL_DUPLEX) == 0U);
        CHECK((confirm.flags & ROAM_CALL_FLAG_RF_AVAILABLE) != 0U);
    }

    SECTION("Called_Serving_Told_Full_Duplex_Answers_And_Grants_Half_Duplex") {
        CallMessage setup = calledServingSetup(far, own, true);
        setup.flags |= ROAM_CALL_FLAG_FULL_DUPLEX;
        injectCall(harness, setup);

        const CallMessage result = lastCallWrite(harness, network::NET_SUBFUNC::ROAM_CALL_RESULT);
        REQUIRE(result.result == CallResult::SUCCESS);
        CHECK((result.flags & ROAM_CALL_FLAG_FULL_DUPLEX) == 0U);

        CallMessage confirm = onSegment(setup, network::NET_SUBFUNC::ROAM_CALL_CONFIRM);
        confirm.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        injectCall(harness, confirm);

        // the extended grant (the caller has no address here) carries the service options in AMBT field 8
        p25::data::DataHeader header;
        uint8_t userData[P25_MAX_PDU_BLOCKS * P25_PDU_CONFIRMED_LENGTH_BYTES + 2U];
        ::memset(userData, 0x00U, sizeof(userData));
        REQUIRE(drainForPDU(*harness.m_control, header, userData));
        CHECK(header.getAMBTOpcode() == TSBKO::IOSP_UU_VCH);
        CHECK((header.getAMBTField8() & 0x20U) == 0U);
        CHECK(getUint24(userData, 7U) == 1001U);
    }
}

TEST_CASE("P25 automatic inhibit never targets an address in a roaming WUID range the FNE reported", "[p25][host][roaming][acl][inhibit][wuidranges]")
{
    using namespace p25::defines;

    const TSBKSiteDataGuard siteDataGuard;
    P25HostHarness harness(true, false, 0U, 1U, false, false, true, true);
    harness.m_ridLookup.addEntry(1001U, true, "home 1001");
    prepareRoaming(harness, true, {});
    HostTestHooks::p25SetInhibitUnauth(*harness.m_control, true);

    // ROAM_HOST_WUID_RANGES built by hand: version 1, hop count 8, transaction ID 0, one range 9500000 - 9500010
    //  ($90F560 - $90F56A); the site's own pool is 9000000 - 9000010
    const uint8_t oneRange[] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U, 0x90U, 0xF5U, 0x60U, 0x90U, 0xF5U, 0x6AU };
    const uint8_t none[] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U };

    // runs the automatic inhibit for an address and reports whether a radio inhibit was aired
    auto inhibited = [&harness](uint32_t srcId) {
        HostTestHooks::p25DenialInhibit(*harness.m_control, srcId);
        return findTSBK(drainTSBKs(*harness.m_control), TSBKO::IOSP_EXT_FNCT) != nullptr;
    };

    SECTION("No_Range_Reported_Behaves_As_Before") {
        CHECK(inhibited(9500005U));
        CHECK_FALSE(inhibited(9000005U));
    }

    SECTION("Reported_Range_Never_Inhibited_Outside_It_Still_Is") {
        HostTestHooks::p25ProcessFneWuidRanges(*harness.m_control, oneRange, sizeof(oneRange));
        CHECK_FALSE(inhibited(9500000U));
        CHECK_FALSE(inhibited(9500005U));
        CHECK_FALSE(inhibited(9500010U));
        CHECK(inhibited(9499999U));
        CHECK(inhibited(9500011U));
        CHECK(inhibited(1006U));

        // the site's own pool is still never inhibited
        CHECK_FALSE(inhibited(9000005U));
    }

    SECTION("Malformed_Report_Changes_Nothing") {
        // truncated, a count beyond the most ranges, and a reserved address: each dropped
        uint8_t tooMany[sizeof(oneRange)];
        ::memcpy(tooMany, oneRange, sizeof(oneRange));
        tooMany[6U] = 17U;
        uint8_t reserved[sizeof(oneRange)];
        ::memcpy(reserved, oneRange, sizeof(oneRange));
        SET_UINT24(0xFFFFFCU, reserved, 10U);

        HostTestHooks::p25ProcessFneWuidRanges(*harness.m_control, oneRange, sizeof(oneRange) - 1U);
        HostTestHooks::p25ProcessFneWuidRanges(*harness.m_control, tooMany, sizeof(tooMany));
        HostTestHooks::p25ProcessFneWuidRanges(*harness.m_control, reserved, sizeof(reserved));
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->systemRangeCount() == 0U);
        CHECK(inhibited(9500005U));

        // after a good report a malformed one leaves it in place
        HostTestHooks::p25ProcessFneWuidRanges(*harness.m_control, oneRange, sizeof(oneRange));
        HostTestHooks::p25ProcessFneWuidRanges(*harness.m_control, tooMany, sizeof(tooMany));
        HostTestHooks::p25ProcessFneWuidRanges(*harness.m_control, none, sizeof(none) - 1U);
        CHECK(HostTestHooks::p25WuidLookup(*harness.m_control)->systemRangeCount() == 1U);
        CHECK_FALSE(inhibited(9500005U));
    }

    SECTION("Empty_Report_Withdraws_The_Ranges") {
        HostTestHooks::p25ProcessFneWuidRanges(*harness.m_control, oneRange, sizeof(oneRange));
        CHECK_FALSE(inhibited(9500005U));
        HostTestHooks::p25ProcessFneWuidRanges(*harness.m_control, none, sizeof(none));
        CHECK(inhibited(9500005U));
    }

    SECTION("Reconfiguring_Roaming_Drops_The_Ranges") {
        HostTestHooks::p25ProcessFneWuidRanges(*harness.m_control, oneRange, sizeof(oneRange));
        REQUIRE(HostTestHooks::p25ConfigureRoaming(*harness.m_control, true, {}, 9000000U, 9000010U));
        CHECK(inhibited(9500005U));
    }

    SECTION("Group_Voice_Request_Denied_Without_Inhibit") {
        // the RID check of an inbound request (VALID_SRCID)
        HostTestHooks::p25ProcessFneWuidRanges(*harness.m_control, oneRange, sizeof(oneRange));
        uint8_t raw[P25_TSBK_LENGTH_BYTES];
        buildGroupVoiceRequest(9500005U, 1U, false, false, raw);
        CHECK_FALSE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));      // a denied request
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, TSBKO::OSP_DENY_RSP) != nullptr);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_EXT_FNCT) == nullptr);

        // control: just outside the range the same request inhibits
        buildGroupVoiceRequest(9500011U, 1U, false, false, raw);
        CHECK_FALSE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));      // a denied request
        tsbks = drainTSBKs(*harness.m_control);
        CHECK(findTSBK(tsbks, TSBKO::OSP_DENY_RSP) != nullptr);
        const std::vector<uint8_t>* inhibit = findTSBK(tsbks, TSBKO::IOSP_EXT_FNCT);
        REQUIRE(inhibit != nullptr);
        CHECK(getUint24(inhibit->data(), 7U) == 9500011U);
    }

    SECTION("Unit_Registration_Refused_Without_Inhibit") {
        // a unit registering as this system's own unit under an address outside the RID ACL
        HostTestHooks::p25ProcessFneWuidRanges(*harness.m_control, oneRange, sizeof(oneRange));
        uint8_t raw[P25_TSBK_LENGTH_BYTES];
        buildUnitRegRequest(0xBB800U, 0x001U, 9500005U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        const std::vector<uint8_t>* rsp = findTSBK(tsbks, TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == ResponseCode::REFUSED);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_EXT_FNCT) == nullptr);

        buildUnitRegRequest(0xBB800U, 0x001U, 9500011U, raw);
        REQUIRE(HostTestHooks::p25ProcessRawTSBK(*harness.m_control, raw));
        tsbks = drainTSBKs(*harness.m_control);
        rsp = findTSBK(tsbks, TSBKO::IOSP_U_REG);
        REQUIRE(rsp != nullptr);
        CHECK((((*rsp)[2U] >> 4) & 0x03U) == ResponseCode::REFUSED);
        CHECK(findTSBK(tsbks, TSBKO::IOSP_EXT_FNCT) != nullptr);
    }

    // the RID check of RF voice (an LDU1 heard without a grant)
    auto voiceFrom = [&harness](uint32_t srcId, bool& denied) {
        uint8_t frame[P25_LDU_FRAME_LENGTH_BYTES + 2U];
        buildP25RFFrame(CAL_P25_LDU1_1K, frame);
        p25::lc::LC lc;
        REQUIRE(lc.decodeLDU1(frame + 2U));
        lc.setSrcId(srcId);
        lc.encodeLDU1(frame + 2U);
        HostTestHooks::p25StampRFFrameNID(*harness.m_control, frame, DUID::LDU1);
        CHECK_FALSE(harness.m_control->processFrame(frame, sizeof(frame)));

        const std::vector<std::vector<uint8_t>> tsbks = drainTSBKs(*harness.m_control);
        denied = findTSBK(tsbks, TSBKO::OSP_DENY_RSP) != nullptr;
        return findTSBK(tsbks, TSBKO::IOSP_EXT_FNCT) != nullptr;
    };

    SECTION("RF_Voice_Denied_Without_Inhibit") {
        HostTestHooks::p25ProcessFneWuidRanges(*harness.m_control, oneRange, sizeof(oneRange));
        bool denied = false;
        CHECK_FALSE(voiceFrom(9500005U, denied));
        CHECK(denied);
    }

    SECTION("RF_Voice_Outside_The_Range_Still_Inhibited") {
        HostTestHooks::p25ProcessFneWuidRanges(*harness.m_control, oneRange, sizeof(oneRange));
        bool denied = false;
        CHECK(voiceFrom(9500011U, denied));
        CHECK(denied);
    }
}

TEST_CASE("P25 network loss preserves alternating LDUs", "[p25][host][network][loss]")
{
    using namespace p25::defines;
    const bool packetLoss = GENERATE(false, true);
    const bool startupLoss = GENERATE(false, true);
    const bool missingLDU1 = GENERATE(false, true);
    P25HostHarness harness(true, true);
    harness.network()->activateForTest();
    p25::lc::LC control;
    control.setLCO(LCO::GROUP);
    control.setSrcId(1001U);
    control.setDstId(2001U);

    std::vector<DUID::E> input = {DUID::LDU1};
    if (!startupLoss)
        input.push_back(DUID::LDU2);
    if (missingLDU1) {
        if (startupLoss)
            input.push_back(DUID::LDU2);
        if (packetLoss)
            input.push_back(DUID::LDU2);
        input.push_back(DUID::LDU1);
    }
    else {
        if (!startupLoss)
            input.push_back(DUID::LDU1);
        if (packetLoss)
            input.push_back(DUID::LDU1);
        input.push_back(DUID::LDU2);
    }

    std::vector<DUID::E> output;
    for (const auto duid : input) {
        harness.network()->queueVoice(control, duid);
        HostTestHooks::p25ProcessNetworkQueue(*harness.m_control);
        uint8_t frame[P25_LDU_FRAME_LENGTH_BYTES + 2U] = {0U};
        uint32_t length = 0U;
        while ((length = harness.m_control->getFrame(frame)) != 0U) {
            p25::NID nid(0x293U);
            REQUIRE(nid.decode(frame + 2U));
            if (nid.getDUID() == DUID::LDU1 || nid.getDUID() == DUID::LDU2) {
                CHECK(length == sizeof(frame));
                const size_t concealedIndex = missingLDU1 ? 2U : (startupLoss ? 1U : 3U);
                if (packetLoss && output.size() == concealedIndex) {
                    p25::Audio audio;
                    for (uint32_t n = 0U; n < 9U; ++n) {
                        uint8_t imbe[RAW_IMBE_LENGTH_BYTES] = {0U};
                        audio.decode(frame + 2U, imbe, n);
                        CHECK(::memcmp(imbe, NULL_IMBE, sizeof(imbe)) == 0);
                    }
                }
                output.push_back(nid.getDUID());
            }
        }
    }
    const size_t expected = input.size() + (packetLoss ? 1U : 0U);
    REQUIRE(output.size() == expected);
    for (size_t i = 0U; i < output.size(); ++i)
        CHECK(output[i] == (i % 2U == 0U ? DUID::LDU1 : DUID::LDU2));
}
