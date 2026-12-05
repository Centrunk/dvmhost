// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 */
#include "p25/RoamingLoopback.h"
#include "common/edac/CRC.h"
#include "common/p25/data/DataBlock.h"
#include "common/network/roaming/P25Roaming.h"
#include "host/network/RPCDefines.h"

#include <catch2/catch_test_macros.hpp>

using namespace roamloop;
using namespace network::roaming;

// The standard trunked site is a dedicated control channel host and one or more voice channel hosts. The control
//  channel host decides the grants and permits the call's parties on a voice channel host by RPC; the voice channel
//  host carries the voice. These tests run two systems of that site type end to end: each site is a control channel
//  host plus a separate voice channel host, every host on its own real network stack and every FNE a real one.
//
// What the harness reproduces of the production wiring: the control channel's channel table names the voice channel
//  by its RPC address and port, and the voice channel's grant is permitted by the control channel's real blocking
//  RPC request (NetRPC::req), which the voice channel's real RPC receive path (NetRPC::clock) answers; the voice
//  channel's call termination notice reaches the control channel's RPC handlers the same way. The control channel
//  announces its voice channel to the FNE as the host does (announceSiteVCs), so the FNE knows the voice channel as
//  part of the site. What it does not reproduce: the RPC transport itself (UDP, its AES layer and the RPC thread:
//  the target runs on the requester's thread, selected for the duration of the call), the voice channel's RPC
//  registration notice to the control channel (the channel table is filled in directly) and the modem.

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    const uint32_t WACN = 0xDEE00U;                                                 // both systems share one WACN
    const uint32_t SYS_A = 0x13BU;                                                  // serving system of the roamer
    const uint32_t SYS_B = 0x911U;                                                  // home system of the roamer

    const uint32_t FNE_A_ID = 100000U;
    const uint16_t FNE_A_PORT = 62031U;
    const uint32_t FNE_B_ID = 200000U;
    const uint16_t FNE_B_PORT = 62041U;
    const uint32_t LINK_B_ID = 200001U;                                             // FNE B's upstream link to FNE A
    const uint16_t LINK_B_PORT = 40021U;

    const uint32_t HOST_A1_ID = 1001U;                                              // system A control channel host
    const uint16_t HOST_A1_PORT = 40001U;
    const uint16_t HOST_A1_RPC = RPC_PORT_BASE + 0U;
    const uint32_t HOST_A2_ID = 1002U;                                              // system A voice channel host
    const uint16_t HOST_A2_PORT = 40002U;
    const uint16_t HOST_A2_RPC = RPC_PORT_BASE + 1U;
    const uint32_t HOST_B1_ID = 2001U;                                              // system B control channel host
    const uint16_t HOST_B1_PORT = 40011U;
    const uint16_t HOST_B1_RPC = RPC_PORT_BASE + 10U;
    const uint32_t HOST_B2_ID = 2002U;                                              // system B voice channel host
    const uint16_t HOST_B2_PORT = 40012U;
    const uint16_t HOST_B2_RPC = RPC_PORT_BASE + 11U;

    const uint32_t CONTROL_CH_NO = 1U;                                              // channel number of every control channel
    const uint32_t VOICE_CH_NO = 2U;                                                // channel number of every voice channel
    const uint32_t CH_ID = 1U;                                                      // channel identifier of both

    const uint32_t ROAMER = 0x001234U;                                              // homed in B, roams to A
    const uint32_t HOME_UNIT_B = 0x002001U;                                         // homed in B, stays in B
    const uint32_t OWN_A = 0x003001U;                                               // homed in A, stays in A
    const uint32_t GROUP_B = 0x0FA1U;                                               // group homed in B
    const uint32_t WGID_A = 600U;                                                   // talkgroup serving GROUP_B at A

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Reads a big-endian 24-bit field.
     * @param[in] buffer Buffer.
     * @param offset Field offset.
     * @returns uint32_t Value.
     */
    uint32_t get24(const std::vector<uint8_t>& buffer, uint32_t offset)
    {
        return ((uint32_t)buffer[offset] << 16) | ((uint32_t)buffer[offset + 1U] << 8) | (uint32_t)buffer[offset + 2U];
    }

    /**
     * @brief Builds an independently encoded U_REG_REQ ISP trunking block (TIA-102.AABC-D 6.1.16).
     * @param netId SUID WACN ID.
     * @param sysId SUID System ID.
     * @param unitId SUID Unit ID.
     * @param[out] raw Trunking block (12 bytes).
     */
    void unitRegRequest(uint32_t netId, uint32_t sysId, uint32_t unitId, uint8_t* raw)
    {
        ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
        raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_U_REG;
        raw[1U] = p25::defines::MFG_STANDARD;
        raw[3U] = (netId >> 12) & 0xFFU;
        raw[4U] = (netId >> 4) & 0xFFU;
        raw[5U] = (uint8_t)(((netId & 0x0FU) << 4) | ((sysId >> 8) & 0x0FU));
        raw[6U] = sysId & 0xFFU;
        raw[7U] = (unitId >> 16) & 0xFFU;
        raw[8U] = (unitId >> 8) & 0xFFU;
        raw[9U] = unitId & 0xFFU;
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    }

    /**
     * @brief Builds an independently encoded abbreviated GRP_AFF_REQ ISP trunking block: octets 3-4 the group's home
     *  System ID, octets 5-6 group address, octets 7-9 source address (TIA-102.AABC-D 6.1.5).
     * @param srcId Source address.
     * @param sysId Home System ID of the group (the site's own for an own group).
     * @param groupId Group address.
     * @param[out] raw Trunking block (12 bytes).
     */
    void groupAffRequest(uint32_t srcId, uint32_t sysId, uint32_t groupId, uint8_t* raw)
    {
        ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
        raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_GRP_AFF;
        raw[1U] = p25::defines::MFG_STANDARD;
        raw[3U] = (sysId >> 8) & 0x0FU;
        raw[4U] = sysId & 0xFFU;
        raw[5U] = (groupId >> 8) & 0xFFU;
        raw[6U] = groupId & 0xFFU;
        raw[7U] = (srcId >> 16) & 0xFFU;
        raw[8U] = (srcId >> 8) & 0xFFU;
        raw[9U] = srcId & 0xFFU;
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    }

    /**
     * @brief Builds an independently encoded GRP_V_REQ ISP trunking block (TIA-102.AABC-D 6.1.7): octet 2 service
     *  options (priority 4), octets 5-6 group address, octets 7-9 source address.
     * @param srcId Source address.
     * @param groupId Group address.
     * @param[out] raw Trunking block (12 bytes).
     */
    void groupVoiceRequest(uint32_t srcId, uint32_t groupId, uint8_t* raw)
    {
        ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
        raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_GRP_VCH;
        raw[1U] = p25::defines::MFG_STANDARD;
        raw[2U] = 0x04U;
        raw[5U] = (groupId >> 8) & 0xFFU;
        raw[6U] = groupId & 0xFFU;
        raw[7U] = (srcId >> 16) & 0xFFU;
        raw[8U] = (srcId >> 8) & 0xFFU;
        raw[9U] = srcId & 0xFFU;
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    }

    /**
     * @brief Builds an independently encoded abbreviated UU_ANS_RSP ISP trunking block (TIA-102.AABC-D 6.1.22).
     * @param responderId Answering unit (source address).
     * @param callerId Calling unit (target address).
     * @param response Answer response.
     * @param[out] raw Trunking block (12 bytes).
     */
    void uuAnswerResponse(uint32_t responderId, uint32_t callerId, uint8_t response, uint8_t* raw)
    {
        ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
        raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_UU_ANS;
        raw[1U] = p25::defines::MFG_STANDARD;
        raw[2U] = 0x04U;
        raw[3U] = response;
        raw[4U] = (callerId >> 16) & 0xFFU;
        raw[5U] = (callerId >> 8) & 0xFFU;
        raw[6U] = callerId & 0xFFU;
        raw[7U] = (responderId >> 16) & 0xFFU;
        raw[8U] = (responderId >> 8) & 0xFFU;
        raw[9U] = responderId & 0xFFU;
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    }

    /**
     * @brief Builds an extended unit-addressed request AMBT naming the target by its full identity
     *  (TIA-102.AABC-D 6.2.8, 6.2.9).
     * @param opcode AMBT opcode.
     * @param srcId Source address.
     * @param netId Target WACN ID.
     * @param sysId Target System ID.
     * @param unitId Target Unit ID.
     * @returns std::unique_ptr<p25::lc::AMBT> Decoded AMBT.
     */
    std::unique_ptr<p25::lc::AMBT> extendedUnitRequest(uint8_t opcode, uint32_t srcId, uint32_t netId, uint32_t sysId,
        uint32_t unitId)
    {
        p25::data::DataHeader header;
        header.setFormat(p25::defines::PDUFormatType::AMBT);
        header.setSAP(p25::defines::PDUSAP::TRUNK_CTRL);
        header.setMFId(p25::defines::MFG_STANDARD);
        header.setOutbound(false);
        header.setLLId(srcId);
        header.setBlocksToFollow(1U);
        header.setAMBTOpcode(opcode);
        header.setAMBTField8(0x04U);
        header.setAMBTField9(0U);

        uint8_t raw[p25::defines::P25_PDU_UNCONFIRMED_LENGTH_BYTES];
        ::memset(raw, 0x00U, sizeof(raw));
        raw[1U] = (netId >> 12) & 0xFFU;
        raw[2U] = (netId >> 4) & 0xFFU;
        raw[3U] = (uint8_t)(((netId & 0x0FU) << 4) | ((sysId >> 8) & 0x0FU));
        raw[4U] = sysId & 0xFFU;
        raw[5U] = (unitId >> 16) & 0xFFU;
        raw[6U] = (unitId >> 8) & 0xFFU;
        raw[7U] = unitId & 0xFFU;

        p25::data::DataBlock blocks[1U];
        blocks[0U].setFormat(header);
        blocks[0U].setData(raw);
        return p25::lc::tsbk::TSBKFactory::createAMBT(header, blocks);
    }

    /**
     * @brief Builds an extended GRP_AFF_REQ AMBT naming the group by its home identity (TIA-102.AABC-D 6.2.5).
     * @param srcId Source address.
     * @param netId Group home WACN ID.
     * @param sysId Group home System ID.
     * @param groupId Group ID.
     * @returns std::unique_ptr<p25::lc::AMBT> Decoded AMBT.
     */
    std::unique_ptr<p25::lc::AMBT> extendedGroupAff(uint32_t srcId, uint32_t netId, uint32_t sysId, uint32_t groupId)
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

        uint8_t raw[p25::defines::P25_PDU_UNCONFIRMED_LENGTH_BYTES];
        ::memset(raw, 0x00U, sizeof(raw));
        raw[0U] = (uint8_t)(((netId & 0x0FU) << 4) | ((sysId >> 8) & 0x0FU));
        raw[1U] = sysId & 0xFFU;
        raw[2U] = (groupId >> 8) & 0xFFU;
        raw[3U] = groupId & 0xFFU;

        p25::data::DataBlock blocks[1U];
        blocks[0U].setFormat(header);
        blocks[0U].setData(raw);
        return p25::lc::tsbk::TSBKFactory::createAMBT(header, blocks);
    }

    /**
     * @brief Builds a roamer's EXT_FNCT RSP acknowledging an extended function sourced by the General FNE address
     *  (octets 2-3 the function, 4-6 the argument, 7-9 the responder).
     * @param function Acknowledged extended function.
     * @param wuid Responding roamer's WUID.
     * @param[out] raw Trunking block with its CRC.
     */
    void extFunctionAck(uint32_t function, uint32_t wuid, uint8_t* raw)
    {
        using namespace p25::defines;

        ::memset(raw, 0x00U, P25_TSBK_LENGTH_BYTES);
        raw[0U] = 0x80U | TSBKO::IOSP_EXT_FNCT;
        raw[1U] = MFG_STANDARD;
        raw[2U] = (function >> 8) & 0xFFU;
        raw[3U] = function & 0xFFU;
        raw[4U] = (WUID_FNE >> 16) & 0xFFU;
        raw[5U] = (WUID_FNE >> 8) & 0xFFU;
        raw[6U] = WUID_FNE & 0xFFU;
        raw[7U] = (wuid >> 16) & 0xFFU;
        raw[8U] = (wuid >> 8) & 0xFFU;
        raw[9U] = wuid & 0xFFU;
        edac::CRC::addCCITT162(raw, P25_TSBK_LENGTH_BYTES);
    }

    /**
     * @brief The voice-user link control word of an aired LDU1 (TIA-102.AABF-D 7.3), as the nine link control octets
     *  give it: LCO 0 group voice channel user (octet 2 service options, octet 3 b0 the S bit, octets 4-5 group
     *  address, octets 6-8 source address) or LCO 10 unit-to-unit voice channel user extended (octets 3-5 target
     *  address, octets 6-8 source ID).
     * @ingroup host_p25
     */
    struct VoiceUser {
        uint8_t lco = 0xFFU;                        //!< Link control opcode (b5-b0 of octet 0).
        bool explicitSource = false;                //!< S bit.
        uint32_t target = 0U;                       //!< Group address (LCO 0) or target address (LCO 10).
        uint32_t source = 0U;                       //!< Source address (LCO 0) or Source ID (LCO 10).
    };

    /**
     * @brief The Source ID Extension link control word (TIA-102.AABF-D 7.3.32) of an aired LDU1: LCO 9, octets 2-3
     *  and the high nibble of octet 4 the WACN ID, the low nibble of octet 4 and octet 5 the System ID, octets 6-8
     *  the Source ID.
     * @ingroup host_p25
     */
    struct SourceExtension {
        uint32_t netId = 0U;                        //!< Source WACN ID.
        uint32_t sysId = 0U;                        //!< Source System ID.
        uint32_t unitId = 0U;                       //!< Source ID.
    };

    /**
     * @brief Classifies the link control words aired in the LDU1s of a call.
     * @param words Link control words (18 octets) in air order.
     * @param[out] users Voice-user words (LCO 0, LCO 3 and LCO 10) in air order.
     * @param[out] extensions Source ID Extension words (LCO 9) in air order.
     * @param[out] others Count of any other link control word.
     * @param[out] pairedWithExtension Count of the voice-user words an LCO 9 word immediately follows.
     */
    void classifyWords(const std::vector<std::vector<uint8_t>>& words, std::vector<VoiceUser>& users,
        std::vector<SourceExtension>& extensions, uint32_t& others, uint32_t& pairedWithExtension)
    {
        users.clear();
        extensions.clear();
        others = 0U;
        pairedWithExtension = 0U;
        for (size_t i = 0U; i < words.size(); i++) {
            const std::vector<uint8_t>& w = words[i];
            REQUIRE(w.size() == 18U);
            const uint8_t lco = w[0U] & 0x3FU;
            if (lco == p25::defines::LCO::GROUP) {
                VoiceUser user;
                user.lco = lco;
                user.explicitSource = (w[3U] & 0x01U) != 0U;
                user.target = ((uint32_t)w[4U] << 8) | w[5U];
                user.source = get24(w, 6U);
                users.push_back(user);
                if (i + 1U < words.size() && (words[i + 1U][0U] & 0x3FU) == p25::defines::LCO::EXPLICIT_SOURCE_ID) {
                    pairedWithExtension++;
                }
            }
            else if (lco == p25::defines::LCO::PRIVATE_EXT) {
                VoiceUser user;
                user.lco = lco;
                user.explicitSource = (w[1U] & 0x01U) != 0U;
                user.target = get24(w, 3U);
                user.source = get24(w, 6U);
                users.push_back(user);
                if (i + 1U < words.size() && (words[i + 1U][0U] & 0x3FU) == p25::defines::LCO::EXPLICIT_SOURCE_ID) {
                    pairedWithExtension++;
                }
            }
            else if (lco == p25::defines::LCO::PRIVATE) {
                VoiceUser user;
                user.lco = lco;
                user.explicitSource = false;
                user.target = get24(w, 3U);
                user.source = get24(w, 6U);
                users.push_back(user);
            }
            else if (lco == p25::defines::LCO::EXPLICIT_SOURCE_ID) {
                SourceExtension ext;
                ext.netId = ((uint32_t)w[2U] << 12) | ((uint32_t)w[3U] << 4) | (w[4U] >> 4);
                ext.sysId = ((uint32_t)(w[4U] & 0x0FU) << 8) | w[5U];
                ext.unitId = get24(w, 6U);
                extensions.push_back(ext);
            }
            else {
                others++;
            }
        }
    }

    /**
     * @brief One P25 voice message (LDU1, LDU2 or terminator) a loopback endpoint wrote, as its network header
     *  names it.
     * @ingroup host_p25
     */
    struct NetVoice {
        uint16_t from = 0U;                         //!< Loopback port of the sender.
        uint16_t to = 0U;                           //!< Loopback port of the receiver.
        uint8_t duid = 0U;                          //!< Data unit (message octet 22).
        uint8_t lco = 0U;                           //!< Link control opcode (message octet 4).
        uint32_t srcId = 0U;                        //!< Source ID (octets 5-7).
        uint32_t dstId = 0U;                        //!< Destination ID (octets 8-10).
        uint32_t sysId = 0U;                        //!< Header System ID (octets 11-12).
        uint8_t controlByte = 0U;                   //!< Header control byte (octet 14).
        uint32_t netId = 0U;                        //!< Header WACN ID (octets 16-18).
    };

    /**
     * @brief Lists the P25 voice messages (LDU1, LDU2, TDU and TDU with link control) the traced datagrams carried.
     * @param trace Fabric trace.
     * @param from Loopback port of the sender, or 0 for any.
     * @param to Loopback port of the receiver, or 0 for any.
     * @returns std::vector<NetVoice> Voice messages in delivery order.
     */
    std::vector<NetVoice> tracedVoice(const std::vector<LoopbackFabric::Trace>& trace, uint16_t from = 0U, uint16_t to = 0U)
    {
        using namespace p25::defines;

        const size_t offset = RTP_HEADER_LENGTH_BYTES + RTP_EXTENSION_HEADER_LENGTH_BYTES + RTP_FNE_HEADER_LENGTH_BYTES;
        std::vector<NetVoice> voice;
        for (const LoopbackFabric::Trace& datagram : trace) {
            if (datagram.data.size() < offset + 24U || (from != 0U && datagram.from != from) || (to != 0U && datagram.to != to)) {
                continue;
            }

            const uint8_t* message = datagram.data.data() + offset;
            if (::memcmp(message, TAG_P25_DATA, 4U) != 0) {
                continue;
            }

            const uint8_t duid = message[22U];
            if (duid != DUID::LDU1 && duid != DUID::LDU2 && duid != DUID::TDU && duid != DUID::TDULC) {
                continue;
            }

            NetVoice entry;
            entry.from = datagram.from;
            entry.to = datagram.to;
            entry.duid = duid;
            entry.lco = message[4U];
            entry.srcId = ((uint32_t)message[5U] << 16) | ((uint32_t)message[6U] << 8) | message[7U];
            entry.dstId = ((uint32_t)message[8U] << 16) | ((uint32_t)message[9U] << 8) | message[10U];
            entry.sysId = ((uint32_t)message[11U] << 8) | message[12U];
            entry.controlByte = message[14U];
            entry.netId = ((uint32_t)message[16U] << 16) | ((uint32_t)message[17U] << 8) | message[18U];
            voice.push_back(entry);
        }

        return voice;
    }

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Two P25 systems on one WACN, each a dedicated control channel host plus a separate voice channel host
     *  behind its own real FNE, the home system's FNE linked upstream to the serving system's FNE as a neighbour.
     */
    class TrunkedSystems {
    public:
        /**
         * @brief Initializes a new instance of the TrunkedSystems class and logs every endpoint in.
         */
        TrunkedSystems() :
            fneA("FNE-A", FNE_A_ID, FNE_A_PORT, WACN, SYS_A),
            fneB("FNE-B", FNE_B_ID, FNE_B_PORT, WACN, SYS_B),
            hostA1("HOST-A1", HOST_A1_ID, HOST_A1_PORT, FNE_A_PORT, p25::SiteData(WACN, SYS_A, 1U, 1U, 1U, CH_ID, CONTROL_CH_NO, 0x00U, 0),
                HOST_A1_RPC, false),
            hostA2("HOST-A2", HOST_A2_ID, HOST_A2_PORT, FNE_A_PORT, p25::SiteData(WACN, SYS_A, 1U, 1U, 1U, CH_ID, VOICE_CH_NO, 0x00U, 0),
                HOST_A2_RPC, true),
            hostB1("HOST-B1", HOST_B1_ID, HOST_B1_PORT, FNE_B_PORT, p25::SiteData(WACN, SYS_B, 1U, 1U, 1U, CH_ID, CONTROL_CH_NO, 0x00U, 0),
                HOST_B1_RPC, false),
            hostB2("HOST-B2", HOST_B2_ID, HOST_B2_PORT, FNE_B_PORT, p25::SiteData(WACN, SYS_B, 1U, 1U, 1U, CH_ID, VOICE_CH_NO, 0x00U, 0),
                HOST_B2_RPC, true),
            linkB(new LoopbackPeerNetwork(FNE_A_PORT, LINK_B_ID)),
            fabric()
        {
            REQUIRE(fneA.configLoaded);
            REQUIRE(fneB.configLoaded);

            linkB->setMetadata("FNE-B", 0U, 0U, 0.0F, 0.0F, 0U, 0U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_B, 1U, 1U);
            linkB->setLookups(&fneB.radios, &fneB.talkgroups);
            linkB->setPeerLookups(&fneB.peers);
            linkB->setMasterPeerId(FNE_B_ID);
            linkB->setP25RoamingIdentity(WACN, SYS_B, 0U);
            linkB->setP25RoamingUnitCall(true);
            fneB.upstream.push_back(linkB);
            FNETestHooks::attachUpstreamPeer(fneB.traffic, LINK_B_ID, linkB);

            fabric.addFNE(&fneA);
            fabric.addFNE(&fneB);
            fabric.addHost(&hostA1);
            fabric.addHost(&hostA2);
            fabric.addHost(&hostB1);
            fabric.addHost(&hostB2);
            fabric.addLink(linkB, LINK_B_PORT);

            hostA1.network->setMetadata("HOST-A1", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_A, 1U, 1U);
            hostA2.network->setMetadata("HOST-A2", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_A, 1U, 1U);
            hostB1.network->setMetadata("HOST-B1", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_B, 1U, 1U);
            hostB2.network->setMetadata("HOST-B2", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_B, 1U, 1U);

            // each site: a dedicated control channel whose only channel is the voice channel host, and the voice
            //  channel host that reports to the control channel
            hostA1.configureRoamingControl({}, WUID_START, WUID_END, false);
            hostB1.configureRoamingControl({}, WUID_START, WUID_END, false);
            for (LoopbackHost* control : { &hostA1, &hostB1 }) {
                control->select();
                HostTestHooks::p25ConfigureRFGrantSteering(*control->control, false, true);
            }

            hostA1.addVoiceChannel(VOICE_CH_NO, HOST_A2_RPC);
            hostB1.addVoiceChannel(VOICE_CH_NO, HOST_B2_RPC);
            hostA1.installGrantRelease();
            hostB1.installGrantRelease();
            hostA2.configureVoiceChannel(lookups::VoiceChData(CH_ID, CONTROL_CH_NO, ADDRESS, HOST_A1_RPC, ""));
            hostB2.configureVoiceChannel(lookups::VoiceChData(CH_ID, CONTROL_CH_NO, ADDRESS, HOST_B1_RPC, ""));

            fneB.radios.addEntry(ROAMER, true, "roamer");
            fneB.radios.addEntry(HOME_UNIT_B, true, "home unit");
            fneA.radios.addEntry(OWN_A, true, "own unit of A");

            // the upstream link carries P25 voice, as with the master's allowP25Traffic on
            FNETestHooks::setHostP25Enabled(fneA.traffic, true);
            FNETestHooks::setHostP25Enabled(fneB.traffic, true);

            // group voice is repeated only to peers the talkgroup rules permit, as in production
            fneB.talkgroups.addEntry(GROUP_B, 0U, true);
            fneA.talkgroups.addEntry(WGID_A, 0U, true);

            // group $0FA1 is homed in B, which lets system A register it; A serves it on talkgroup 600
            fneB.talkgroups.addEntry(GROUP_B, 0U, true);
            REQUIRE(fneB.loadRoamingConfig("p25RoamingGroupSystems:\n  - netId: \"DEE00\"\n    sysId: \"13B\"\n"
                "    talkgroups:\n      - 4001\n"));
            yaml::Node map;
            REQUIRE(yaml::Parse(map, std::string("roamingGroupMap:\n  - DEE00.911.0FA1=600\n")));
            REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*hostA1.control, map["roamingGroupMap"], true));
            REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*hostA2.control, map["roamingGroupMap"], true));

            loginAll();
        }

        /**
         * @brief Runs the real login exchange of every endpoint, then has each control channel host announce its voice
         *  channel host to its FNE, as the host does after the voice channel's registration.
         */
        void loginAll()
        {
            linkB->startLogin();
            REQUIRE(fabric.pump());
            for (LoopbackHost* host : { &hostA1, &hostA2, &hostB1, &hostB2 }) {
                host->network->startLogin();
            }

            REQUIRE(fabric.pump());
            hostA1.select();
            REQUIRE(hostA1.network->announceSiteVCs({ HOST_A2_ID }));
            hostB1.select();
            REQUIRE(hostB1.network->announceSiteVCs({ HOST_B2_ID }));
            REQUIRE(fabric.pump());
        }

        /**
         * @brief Registers the roamer at control channel host A1 and returns the WUID it was accepted under.
         * @returns uint32_t WUID from the U_REG_RSP, or 0 if not accepted.
         */
        uint32_t registerRoamerAtA()
        {
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            unitRegRequest(WACN, SYS_B, ROAMER, raw);
            REQUIRE(hostA1.rf(raw));
            REQUIRE(fabric.pump());
            hostA1.drainAir();
            const std::vector<std::vector<uint8_t>> rsp = hostA1.aired(p25::defines::TSBKO::IOSP_U_REG);
            if (rsp.empty() || ((rsp.back()[2U] >> 4) & 0x03U) != p25::defines::ResponseCode::ACCEPT) {
                return 0U;
            }

            return get24(rsp.back(), 7U);
        }

        /**
         * @brief Affiliates the registered roamer to the group homed in B at control channel host A1.
         * @param wuid The roamer's WUID.
         * @returns bool True if the extended affiliation response accepted it.
         */
        bool affiliateRoamerAtA(uint32_t wuid)
        {
            hostA1.select();
            REQUIRE(HostTestHooks::p25ProcessAMBT(*hostA1.control, extendedGroupAff(wuid, WACN, SYS_B, GROUP_B)));
            REQUIRE(fabric.pump());
            hostA1.drainAir();
            const std::vector<AirFrame> rsp = hostA1.airedAMBT(p25::defines::TSBKO::IOSP_GRP_AFF);
            return rsp.size() == 1U && (rsp[0U].pduData[8U] & 0x03U) == p25::defines::ResponseCode::ACCEPT;
        }

        /**
         * @brief Registers a unit of a system at that system's control channel host.
         * @param host Control channel host of the unit's own system.
         * @param sysId System ID of the host's system.
         * @param unitId Unit ID.
         * @returns bool True if accepted on air.
         */
        bool registerOwnUnit(LoopbackHost& host, uint32_t sysId, uint32_t unitId)
        {
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            unitRegRequest(WACN, sysId, unitId, raw);
            REQUIRE(host.rf(raw));
            REQUIRE(fabric.pump());
            host.drainAir();
            const std::vector<std::vector<uint8_t>> rsp = host.aired(p25::defines::TSBKO::IOSP_U_REG);
            return !rsp.empty() && ((rsp.back()[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::ACCEPT;
        }

        /**
         * @brief Affiliates an own unit to a group of its own system at that system's control channel host.
         * @param host Control channel host.
         * @param sysId System ID of the host's system.
         * @param unitId Unit ID.
         * @param groupId Group address.
         * @returns bool True if the abbreviated affiliation response accepted it.
         */
        bool affiliateOwnUnit(LoopbackHost& host, uint32_t sysId, uint32_t unitId, uint32_t groupId)
        {
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            groupAffRequest(unitId, sysId, groupId, raw);
            REQUIRE(host.rf(raw));
            REQUIRE(fabric.pump());
            host.drainAir();
            const std::vector<std::vector<uint8_t>> rsp = host.aired(p25::defines::TSBKO::IOSP_GRP_AFF);
            return !rsp.empty() && (rsp.back()[2U] & 0x03U) == p25::defines::ResponseCode::ACCEPT;
        }

        /**
         * @brief Has the registered and affiliated roamer ask for a group voice channel and waits for the grant.
         * @param wuid Roamer's WUID at system A's site.
         * @returns bool True if the control channel granted the mapped group and its voice channel host was permitted.
         */
        bool grantRoamerGroupCall(uint32_t wuid)
        {
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            groupVoiceRequest(wuid, WGID_A, raw);
            REQUIRE(hostA1.rf(raw));
            REQUIRE(fabric.pump());
            drainAll();
            return HostTestHooks::p25IsGranted(*hostA1.control, WGID_A) && HostTestHooks::p25PermittedDstId(*hostA2.control) == WGID_A;
        }

        /**
         * @brief Has a radio key up on a voice channel host for a number of voice superframes.
         * @param voiceChannel Voice channel host the radio transmits on.
         * @param srcId Source address the radio uses on the site.
         * @param dstId Destination address the radio uses on the site.
         * @param dualWord True if the radio flags S and alternates the Source ID Extension for the unit with the voice-user word.
         * @param superframes Number of LDU1 and LDU2 pairs.
         * @param homeNetId WACN ID of the radio's home system, for the extension.
         * @param homeSysId System ID of the radio's home system, for the extension.
         * @param homeUnitId Unit ID of the radio in its home system, for the extension.
         * @param unitToUnit True if the radio sends the abbreviated private call word instead of group voice.
         * @returns bool True if the host accepted every frame.
         */
        bool talk(LoopbackHost& voiceChannel, uint32_t srcId, uint32_t dstId, bool dualWord, uint32_t superframes,
            uint32_t homeNetId = WACN, uint32_t homeSysId = SYS_B, uint32_t homeUnitId = ROAMER, bool unitToUnit = false)
        {
            using namespace p25::defines;

            p25::lc::LC user;
            user.setLCO(unitToUnit ? LCO::PRIVATE : LCO::GROUP);
            user.setMFId(MFG_STANDARD);
            user.setGroup(!unitToUnit);
            user.setPriority(4U);
            user.setSrcId(srcId);
            user.setDstId(dstId);
            user.setExplicitId(dualWord);

            p25::lc::LC extension;
            extension.setLCO(LCO::EXPLICIT_SOURCE_ID);
            extension.setMFId(MFG_STANDARD);
            extension.setNetId(homeNetId);
            extension.setSysId(homeSysId);
            extension.setSrcId(homeUnitId);

            bool accepted = true;
            for (uint32_t i = 0U; i < superframes; i++) {
                accepted = voiceChannel.rfLDU1((dualWord && (i & 1U) == 1U) ? extension : user) && accepted;
                accepted = voiceChannel.rfLDU2() && accepted;
                REQUIRE(fabric.pump());
                drainAll();
            }

            return accepted;
        }

        /**
         * @brief Has the registered roamer call the registered home unit, which answers and proceeds.
         * @param wuid Roamer's WUID at system A's site.
         * @returns bool True if both control channels granted the call.
         */
        bool placeRoamerCall(uint32_t wuid)
        {
            hostA1.select();
            REQUIRE(HostTestHooks::p25ProcessAMBT(*hostA1.control,
                extendedUnitRequest(p25::defines::TSBKO::IOSP_UU_VCH, wuid, WACN, SYS_B, HOME_UNIT_B)));
            REQUIRE(fabric.pump());
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            uuAnswerResponse(HOME_UNIT_B, ROAMER, p25::defines::ResponseCode::ANS_PROCEED, raw);
            REQUIRE(hostB1.rf(raw));
            REQUIRE(fabric.pump());
            drainAll();
            return HostTestHooks::p25IsU2UGranted(*hostA1.control, wuid, 0U) &&
                HostTestHooks::p25IsU2UGranted(*hostB1.control, ROAMER, HOME_UNIT_B);
        }

        /**
         * @brief Drains what every host put on air into its air log.
         */
        void drainAll()
        {
            for (LoopbackHost* host : { &hostA1, &hostA2, &hostB1, &hostB2 }) {
                host->drainAir();
            }
        }

        /**
         * @brief Forgets every host's air log.
         */
        void clearAll()
        {
            for (LoopbackHost* host : { &hostA1, &hostA2, &hostB1, &hostB2 }) {
                host->clearAir();
            }
        }

        LoopbackFNE fneA;                           //!< System A's FNE (serving system of the roamer).
        LoopbackFNE fneB;                           //!< System B's FNE (home system of the roamer).
        LoopbackHost hostA1;                        //!< System A control channel host.
        LoopbackHost hostA2;                        //!< System A voice channel host.
        LoopbackHost hostB1;                        //!< System B control channel host.
        LoopbackHost hostB2;                        //!< System B voice channel host.
        LoopbackPeerNetwork* linkB;                 //!< FNE B's upstream link to FNE A (owned by fneB).
        LoopbackFabric fabric;                      //!< Frame mover.
    };
} // namespace

TEST_CASE("P25 trunked roaming loopback: a control channel host permits its voice channel host over RPC for a roamer's group call",
    "[p25][roaming][roamloop][voicech][group]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    world.hostA1.clearAir();

    // the roamer asks for a group voice channel on its mapped group
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    groupVoiceRequest(wuid, WGID_A, raw);
    REQUIRE(world.hostA1.rf(raw));
    REQUIRE(world.fabric.pump());
    world.hostA1.drainAir();

    CHECK(world.hostA1.aired(TSBKO::OSP_DENY_RSP).empty());
    const std::vector<std::vector<uint8_t>> grant = world.hostA1.aired(TSBKO::IOSP_GRP_VCH);
    REQUIRE_FALSE(grant.empty());
    CHECK(((uint32_t)grant.back()[5U] << 8 | grant.back()[6U]) == WGID_A);
    CHECK(get24(grant.back(), 7U) == wuid);
    CHECK((grant.back()[3U] >> 4) == CH_ID);
    CHECK((((uint32_t)(grant.back()[3U] & 0x0FU) << 8) | grant.back()[4U]) == VOICE_CH_NO);
    CHECK(HostTestHooks::p25IsGranted(*world.hostA1.control, WGID_A));

    // the permit reached the voice channel host over RPC and names the group by its home identity
    CHECK(HostTestHooks::p25PermittedDstId(*world.hostA2.control) == WGID_A);
    const SGID group = HostTestHooks::p25PermittedGroup(*world.hostA2.control);
    CHECK(group.netId == WACN);
    CHECK(group.sysId == SYS_B);
    CHECK(group.groupId == GROUP_B);
}

TEST_CASE("P25 trunked roaming loopback: a roamer's group voice on the voice channel is carried to the group's home sites by the FNEs",
    "[p25][roaming][roamloop][voicech][group]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.affiliateOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B, GROUP_B));
    REQUIRE(world.grantRoamerGroupCall(wuid));
    world.fabric.trace.clear();

    // a radio that sends only the voice-user link control word, with its WUID as source, on the voice channel it was
    //  granted
    REQUIRE(world.talk(world.hostA2, wuid, WGID_A, false, 8U));

    // the voice channel names the talker by its home Unit ID and the group by its home identity; both are flagged
    const std::vector<NetVoice> fromVoiceChannel = tracedVoice(world.fabric.trace, HOST_A2_PORT, FNE_A_PORT);
    REQUIRE(fromVoiceChannel.size() == 16U);
    for (const NetVoice& v : fromVoiceChannel) {
        CHECK(v.srcId == ROAMER);
        CHECK(v.dstId == GROUP_B);
        CHECK(v.sysId == SYS_B);
        CHECK(v.netId == WACN);
        CHECK(v.controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
    }

    // the serving FNE carries it on the call segment to the group home with the same naming
    const std::vector<NetVoice> overLink = tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT);
    REQUIRE(overLink.size() == 16U);
    for (const NetVoice& v : overLink) {
        CHECK(v.srcId == ROAMER);
        CHECK(v.dstId == GROUP_B);
        CHECK(v.sysId == SYS_B);
        CHECK(v.netId == WACN);
        CHECK(v.controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
    }

    // the group home delivers it to both hosts of its site as its own unit on its own group, nothing flagged
    for (const uint16_t port : { HOST_B1_PORT, HOST_B2_PORT }) {
        const std::vector<NetVoice> delivered = tracedVoice(world.fabric.trace, FNE_B_PORT, port);
        REQUIRE(delivered.size() == 16U);
        for (const NetVoice& v : delivered) {
            CHECK(v.srcId == ROAMER);
            CHECK(v.dstId == GROUP_B);
            CHECK(v.controlByte == 0U);
        }
    }

    // nothing returns to the serving site
    CHECK(tracedVoice(world.fabric.trace, FNE_A_PORT, HOST_A1_PORT).empty());
    CHECK(tracedVoice(world.fabric.trace, FNE_A_PORT, HOST_A2_PORT).empty());
}

TEST_CASE("P25 trunked roaming loopback: a roamer's group voice is aired by the group's home site control and voice channel hosts",
    "[p25][roaming][roamloop][voicech][group]")
{
    using namespace p25::defines;

    // a dedicated control channel carries no network voice and grants a call started elsewhere only from the group
    //  voice grant block the FNE sends every site holding the group for a grant request at one of them; the group
    //  home gives its sites that same grant when it grants the floor to a talker at a serving system elsewhere
    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.affiliateOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B, GROUP_B));
    REQUIRE(world.grantRoamerGroupCall(wuid));
    REQUIRE(world.talk(world.hostA2, wuid, WGID_A, false, 8U));
    REQUIRE(world.fabric.advance(1000U));
    world.drainAll();

    // the home site's control channel granted its voice channel for the group
    CHECK(HostTestHooks::p25IsGranted(*world.hostB1.control, GROUP_B));
    CHECK(HostTestHooks::p25PermittedDstId(*world.hostB2.control) == GROUP_B);

    // with the group voice grant a call started at another of its sites gets: the group, the roamer's home Unit ID and
    //  the voice channel
    const std::vector<std::vector<uint8_t>> grant = world.hostB1.aired(TSBKO::IOSP_GRP_VCH);
    REQUIRE_FALSE(grant.empty());
    CHECK(((uint32_t)grant.back()[5U] << 8 | grant.back()[6U]) == GROUP_B);
    CHECK(get24(grant.back(), 7U) == ROAMER);
    CHECK((((uint32_t)(grant.back()[3U] & 0x0FU) << 8) | grant.back()[4U]) == VOICE_CH_NO);

    // and its voice channel airs the talker as the roamer's home identity on a group of its own system: voice-user LC 0,
    //  S clear, no Source ID Extension
    std::vector<VoiceUser> users;
    std::vector<SourceExtension> extensions;
    uint32_t others = 0U, paired = 0U;
    classifyWords(world.hostB2.airedLDU1Words(), users, extensions, others, paired);
    REQUIRE(users.size() == 8U);
    for (const VoiceUser& u : users) {
        CHECK(u.lco == LCO::GROUP);
        CHECK_FALSE(u.explicitSource);
        CHECK(u.target == GROUP_B);
        CHECK(u.source == ROAMER);
    }
    CHECK(extensions.empty());
    CHECK(others == 0U);
    CHECK(world.hostB1.airedLDU1Words().empty());
}

TEST_CASE("P25 trunked roaming loopback: a roamer's radio that flags S and sends the Source ID Extension keeps its call on the voice channel",
    "[p25][roaming][roamloop][voicech][group]")
{
    using namespace p25::defines;

    // a roamer's radio sends the Source ID Extension at least once in three link controls; the voice that carries it (LDU1
    //  LCO 9 and the LDU2 and terminator after it) is still named by the roamer's home identity on a group of the roamer's
    //  system, so the FNE keeps the talk spurt the grant named instead of denying it as another local talker
    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.affiliateOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B, GROUP_B));
    REQUIRE(world.grantRoamerGroupCall(wuid));
    world.fabric.trace.clear();

    CHECK(world.talk(world.hostA2, wuid, WGID_A, true, 8U));

    // every message names the talker as a roaming SU of the group's system and the group by its home identity
    const std::vector<NetVoice> fromVoiceChannel = tracedVoice(world.fabric.trace, HOST_A2_PORT, FNE_A_PORT);
    REQUIRE(fromVoiceChannel.size() == 16U);
    for (const NetVoice& v : fromVoiceChannel) {
        CHECK(v.srcId == ROAMER);
        CHECK(v.dstId == GROUP_B);
        CHECK(v.controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
    }

    // and the whole talk spurt reaches the group home
    CHECK(tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT).size() == 16U);
}

TEST_CASE("P25 trunked roaming loopback: a roamer's call ends on the voice channel and releases the grant and clears the permit",
    "[p25][roaming][roamloop][voicech][group]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.affiliateOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B, GROUP_B));
    LoopbackHost::rpcLog().clear();
    REQUIRE(world.grantRoamerGroupCall(wuid));
    REQUIRE(world.talk(world.hostA2, wuid, WGID_A, false, 4U));
    CHECK(HostTestHooks::p25IsGranted(*world.hostA1.control, WGID_A));

    // the radio unkeys: the voice channel tells its control channel, which releases the grant and clears the permit
    LoopbackHost::rpcLog().clear();
    REQUIRE(world.hostA2.rfTDU());
    REQUIRE(world.fabric.pump());
    REQUIRE(world.fabric.advance(3000U));
    world.drainAll();

    bool released = false, cleared = false;
    for (const LoopbackHost::RpcMessage& message : LoopbackHost::rpcLog()) {
        released = released || (message.from == HOST_A2_RPC && message.to == HOST_A1_RPC && message.function == RPC_RELEASE_P25_TG);
        cleared = cleared || (message.from == HOST_A1_RPC && message.to == HOST_A2_RPC && message.function == RPC_PERMIT_P25_TG);
    }
    CHECK(released);
    CHECK(cleared);
    CHECK_FALSE(HostTestHooks::p25IsGranted(*world.hostA1.control, WGID_A));
    CHECK(HostTestHooks::p25PermittedDstId(*world.hostA2.control) == 0U);
}

TEST_CASE("P25 trunked roaming loopback: a roamer's terminator on the voice channel reaches the group's home",
    "[p25][roaming][roamloop][voicech][group]")
{
    using namespace p25::defines;

    // the control channel's release clears the voice channel's permit, the voice channel's only record of the roamer's
    //  home identity and of the group's; the voice channel names the terminator before it tells the control channel
    //  of the release, and the deferred terminator names the group by its home identity as the voice did
    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.affiliateOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B, GROUP_B));
    REQUIRE(world.grantRoamerGroupCall(wuid));
    REQUIRE(world.talk(world.hostA2, wuid, WGID_A, false, 4U));
    world.fabric.trace.clear();

    REQUIRE(world.hostA2.rfTDU());
    REQUIRE(world.fabric.pump());
    REQUIRE(world.fabric.advance(3000U));
    world.drainAll();

    const std::vector<NetVoice> ended = tracedVoice(world.fabric.trace, HOST_A2_PORT, FNE_A_PORT);
    REQUIRE_FALSE(ended.empty());
    CHECK(ended.back().duid == DUID::TDU);
    CHECK(ended.back().srcId == ROAMER);
    CHECK(ended.back().dstId == GROUP_B);
    CHECK(ended.back().sysId == SYS_B);
    CHECK(ended.back().netId == WACN);
    CHECK(ended.back().controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));

    // exactly one terminator, carried on the call segment with the same naming
    size_t terminators = 0U;
    for (const NetVoice& v : ended) {
        terminators += (v.duid == DUID::TDU || v.duid == DUID::TDULC) ? 1U : 0U;
    }
    CHECK(terminators == 1U);
    const std::vector<NetVoice> overLink = tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT);
    REQUIRE_FALSE(overLink.empty());
    CHECK(overLink.back().duid == DUID::TDU);
    CHECK(overLink.back().srcId == ROAMER);
    CHECK(overLink.back().dstId == GROUP_B);
    CHECK(overLink.back().controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
}

TEST_CASE("P25 trunked roaming loopback: the group home's sites hear the terminator of a roamer's talk spurt",
    "[p25][roaming][roamloop][voicech][group]")
{
    using namespace p25::defines;

    // the serving FNE sends the end of the talk spurt (PTT_END) on the call segment only after it has forwarded the
    //  terminator that caused it, so the group home still carries the talk spurt when the terminator arrives and its
    //  own sites hear it (P25RoamingGroupCallService::routeVoice() holds the end back for the caller)
    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.affiliateOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B, GROUP_B));
    REQUIRE(world.grantRoamerGroupCall(wuid));
    REQUIRE(world.talk(world.hostA2, wuid, WGID_A, false, 4U));
    world.fabric.trace.clear();

    REQUIRE(world.hostA2.rfTDU());
    REQUIRE(world.fabric.pump());
    world.drainAll();

    // the group home ends the talk spurt at its site: its voice channel hears the terminator before any timeout
    const std::vector<NetVoice> home = tracedVoice(world.fabric.trace, FNE_B_PORT, HOST_B2_PORT);
    REQUIRE_FALSE(home.empty());
    CHECK((home.back().duid == DUID::TDU || home.back().duid == DUID::TDULC));

    // the end of the talk spurt followed the terminator, and the home's site is no longer keyed by the network voice
    //  (the host takes one queued network frame per tick; its network watchdog is not clocked here, so only the
    //  terminator can end the voice)
    REQUIRE(world.fabric.advance(3000U));
    world.drainAll();
    CHECK(HostTestHooks::p25NetState(*world.hostB2.control) == RS_NET_IDLE);
}

TEST_CASE("P25 trunked roaming loopback: a roamer's terminator lost toward the group home still ends the talk spurt at its sites",
    "[p25][roaming][roamloop][voicech][group]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.affiliateOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B, GROUP_B));
    REQUIRE(world.grantRoamerGroupCall(wuid));
    REQUIRE(world.talk(world.hostA2, wuid, WGID_A, false, 4U));
    CHECK(HostTestHooks::p25NetState(*world.hostB2.control) == RS_NET_AUDIO);
    world.fabric.trace.clear();

    // the terminator never arrives at the group home; the end of the talk spurt, a message of its own, does
    world.fabric.loses = [](const LoopbackFabric::Trace& datagram) {
        const size_t offset = RTP_HEADER_LENGTH_BYTES + RTP_EXTENSION_HEADER_LENGTH_BYTES + RTP_FNE_HEADER_LENGTH_BYTES;
        return datagram.from == FNE_A_PORT && datagram.to == LINK_B_PORT && datagram.data.size() >= offset + 24U &&
            ::memcmp(datagram.data.data() + offset, TAG_P25_DATA, 4U) == 0 &&
            (datagram.data[offset + 22U] == DUID::TDU || datagram.data[offset + 22U] == DUID::TDULC);
    };
    REQUIRE(world.hostA2.rfTDU());
    REQUIRE(world.fabric.pump());
    world.drainAll();
    world.fabric.loses = nullptr;
    CHECK(world.fabric.lost.size() == 1U);
    CHECK(tracedVoice(world.fabric.trace, FNE_B_PORT, HOST_B2_PORT).empty());

    // the home's site is still keyed by the voice it heard, and ends on its own network voice watchdog, which the host
    //  clocks on its main loop (run out here); the end of the talk spurt released the floor at the group home
    REQUIRE(world.fabric.advance(3000U));
    world.drainAll();
    CHECK(HostTestHooks::p25NetState(*world.hostB2.control) == RS_NET_AUDIO);
    CHECK(HostTestHooks::p25NetworkWatchdog(*world.hostB2.control).isRunning());
    world.hostB2.select();
    HostTestHooks::p25NetworkWatchdog(*world.hostB2.control).clock(0x7FFFFFFFU);
    HostTestHooks::p25RunOutCallTermination(*world.hostB2.control);
    CHECK(HostTestHooks::p25NetState(*world.hostB2.control) == RS_NET_IDLE);
    CHECK_FALSE(HostTestHooks::p25IsGranted(*world.hostA1.control, WGID_A));
}

TEST_CASE("P25 trunked roaming loopback: the network rejecting a roamer's call in progress names the terminator before the control channel is told",
    "[p25][roaming][roamloop][voicech][group]")
{
    using namespace p25::defines;

    // the In-Call Control reject ends the call on the voice channel like the frame loss path does: the control channel
    //  withdraws the voice channel's permit when it is told of the release, and the permit is the voice channel's only
    //  record of the roamer's home identity and of the group's, so the terminator is named first
    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.affiliateOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B, GROUP_B));
    REQUIRE(world.grantRoamerGroupCall(wuid));
    REQUIRE(world.talk(world.hostA2, wuid, WGID_A, false, 4U));
    CHECK(HostTestHooks::p25IsGranted(*world.hostA1.control, WGID_A));
    world.fabric.trace.clear();
    LoopbackHost::rpcLog().clear();

    // the reject path tells the control channel itself only for a grant the host holds: a voice channel host holds none
    //  of its own unless it is given a channel to grant, so one is seeded to reach that path
    world.hostA2.select();
    world.hostA2.chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
    REQUIRE(world.hostA2.chLookup.initializeRFCh(1U));
    REQUIRE(HostTestHooks::p25SeedGrant(*world.hostA2.control, wuid, WGID_A, false));
    HostTestHooks::p25ProcessInCallCtrl(*world.hostA2.control, network::NET_ICC::REJECT_TRAFFIC, WGID_A);
    REQUIRE(world.fabric.pump());
    REQUIRE(world.fabric.advance(3000U));
    world.drainAll();

    // one terminator, named as the call's voice was
    const std::vector<NetVoice> ended = tracedVoice(world.fabric.trace, HOST_A2_PORT, FNE_A_PORT);
    size_t terminators = 0U;
    for (const NetVoice& v : ended) {
        terminators += (v.duid == DUID::TDU || v.duid == DUID::TDULC) ? 1U : 0U;
    }
    REQUIRE(terminators == 1U);
    CHECK(ended.back().duid == DUID::TDU);
    CHECK(ended.back().srcId == ROAMER);
    CHECK(ended.back().dstId == GROUP_B);
    CHECK(ended.back().sysId == SYS_B);
    CHECK(ended.back().netId == WACN);
    CHECK(ended.back().controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));

    // and it reaches the group home, while the control channel still releases its grant and clears the permit
    const std::vector<NetVoice> overLink = tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT);
    REQUIRE_FALSE(overLink.empty());
    CHECK(overLink.back().duid == DUID::TDU);
    CHECK(overLink.back().dstId == GROUP_B);
    bool released = false;
    for (const LoopbackHost::RpcMessage& message : LoopbackHost::rpcLog()) {
        released = released || (message.from == HOST_A2_RPC && message.to == HOST_A1_RPC && message.function == RPC_RELEASE_P25_TG);
    }
    CHECK(released);
    CHECK_FALSE(HostTestHooks::p25IsGranted(*world.hostA1.control, WGID_A));
    CHECK(HostTestHooks::p25PermittedDstId(*world.hostA2.control) == 0U);
}

TEST_CASE("P25 trunked roaming loopback: a roamer's terminator with link control on the voice channel names the group by its home identity",
    "[p25][roaming][roamloop][voicech][group]")
{
    using namespace p25::defines;

    // the RF terminator with link control is named by Control::rfTerminatorNetworkNaming() before it is sent; it is
    //  driven directly because the group voice channel user TDULC decoder misplaces the talkgroup (see the report)
    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.affiliateOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B, GROUP_B));
    REQUIRE(world.grantRoamerGroupCall(wuid));
    REQUIRE(world.talk(world.hostA2, wuid, WGID_A, false, 4U));

    // named as the call's voice: the roamer's home Unit ID and the group's home identity, both flagged
    p25::lc::LC lc;
    lc.setLCO(LCO::GROUP);
    lc.setSrcId(wuid);
    lc.setDstId(WGID_A);
    uint8_t controlByte = 0U;
    world.hostA2.select();
    REQUIRE(HostTestHooks::p25RfTerminatorNetworkNaming(*world.hostA2.control, lc, controlByte));
    CHECK(lc.getSrcId() == ROAMER);
    CHECK(lc.getDstId() == GROUP_B);
    CHECK(lc.getSysId() == SYS_B);
    CHECK(lc.getNetId() == WACN);
    CHECK(controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));

    // an own unit on a talkgroup of this system is left as it is
    p25::lc::LC own;
    own.setLCO(LCO::GROUP);
    own.setSrcId(OWN_A);
    own.setDstId(WGID_A + 1U);
    controlByte = 0U;
    REQUIRE(HostTestHooks::p25RfTerminatorNetworkNaming(*world.hostA2.control, own, controlByte));
    CHECK(own.getSrcId() == OWN_A);
    CHECK(own.getDstId() == WGID_A + 1U);
    CHECK(controlByte == 0U);
}

TEST_CASE("P25 trunked roaming loopback: a roamer's group call lost on the voice channel without a terminator still ends at the group's home",
    "[p25][roaming][roamloop][voicech][group]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.affiliateOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B, GROUP_B));
    REQUIRE(world.grantRoamerGroupCall(wuid));
    REQUIRE(world.talk(world.hostA2, wuid, WGID_A, false, 4U));
    world.fabric.trace.clear();

    // the radio fades: no terminator, the modem reports lost frames until the voice channel ends the call
    for (uint32_t i = 0U; i < 64U; i++) {
        uint8_t lost[P25_LDU_FRAME_LENGTH_BYTES + 2U];
        ::memset(lost, 0x00U, sizeof(lost));
        lost[0U] = modem::TAG_LOST;
        world.hostA2.rfFrame(lost, sizeof(lost));
    }
    REQUIRE(world.fabric.pump());
    REQUIRE(world.fabric.advance(1000U));
    world.drainAll();

    const std::vector<NetVoice> ended = tracedVoice(world.fabric.trace, HOST_A2_PORT, FNE_A_PORT);
    REQUIRE_FALSE(ended.empty());
    CHECK(ended.back().duid == DUID::TDU);
    CHECK(ended.back().srcId == ROAMER);
    CHECK(ended.back().dstId == GROUP_B);
    CHECK(ended.back().controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
    CHECK_FALSE(tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT).empty());
    CHECK_FALSE(HostTestHooks::p25IsGranted(*world.hostA1.control, WGID_A));
}

TEST_CASE("P25 trunked roaming loopback: a roamer's group grant to an unreachable voice channel is refused and frees the group home's floor",
    "[p25][roaming][roamloop][voicech][group]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.affiliateOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B, GROUP_B));
    world.clearAll();

    // the control channel cannot permit its voice channel: the radio is refused and no grant is held
    world.hostA2.setRpcReachable(false);
    CHECK_FALSE(world.grantRoamerGroupCall(wuid));
    world.hostA2.setRpcReachable(true);
    CHECK_FALSE(HostTestHooks::p25IsGranted(*world.hostA1.control, WGID_A));
    CHECK(HostTestHooks::p25PermittedDstId(*world.hostA2.control) == 0U);
    const std::vector<std::vector<uint8_t>> deny = world.hostA1.aired(TSBKO::OSP_DENY_RSP);
    REQUIRE_FALSE(deny.empty());
    CHECK(deny.back()[3U] == ReasonCode::DENY_NO_RF_RSRC_AVAIL);

    // the talk spurt the group home granted carries no voice and ends on the first voice timeout of the serving FNE;
    //  the home unit then gets the floor
    REQUIRE(world.fabric.advance(6000U));
    world.drainAll();
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    groupVoiceRequest(HOME_UNIT_B, GROUP_B, raw);
    REQUIRE(world.hostB1.rf(raw));
    REQUIRE(world.fabric.pump());
    world.drainAll();
    CHECK(HostTestHooks::p25IsGranted(*world.hostB1.control, GROUP_B));
}

TEST_CASE("P25 trunked roaming loopback: a home unit's group voice is aired to the roamer by the serving site's control and voice channel hosts",
    "[p25][roaming][roamloop][voicech][group]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.affiliateOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B, GROUP_B));

    // the home unit asks for the group at its own site and keys up on the voice channel the home's control channel grants
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    groupVoiceRequest(HOME_UNIT_B, GROUP_B, raw);
    REQUIRE(world.hostB1.rf(raw));
    REQUIRE(world.fabric.pump());
    world.drainAll();
    REQUIRE(HostTestHooks::p25IsGranted(*world.hostB1.control, GROUP_B));
    REQUIRE(HostTestHooks::p25PermittedDstId(*world.hostB2.control) == GROUP_B);
    world.fabric.trace.clear();

    REQUIRE(world.talk(world.hostB2, HOME_UNIT_B, GROUP_B, false, 8U, WACN, SYS_B, HOME_UNIT_B));
    REQUIRE(world.fabric.advance(2000U));
    world.drainAll();

    // the serving site's control channel granted its voice channel for the mapped group
    CHECK(HostTestHooks::p25IsGranted(*world.hostA1.control, WGID_A));
    CHECK(HostTestHooks::p25PermittedDstId(*world.hostA2.control) == WGID_A);

    // the voice channel airs the home unit, which has no address at the serving site, as source 0 flagged S with its home
    //  identity in the Source ID Extension that follows
    std::vector<VoiceUser> users;
    std::vector<SourceExtension> extensions;
    uint32_t others = 0U, paired = 0U;
    classifyWords(world.hostA2.airedLDU1Words(), users, extensions, others, paired);
    // the user word and the extension alternate, one LDU1 each
    REQUIRE(users.size() >= 3U);
    for (const VoiceUser& u : users) {
        CHECK(u.lco == LCO::GROUP);
        CHECK(u.explicitSource);
        CHECK(u.target == WGID_A);
        CHECK(u.source == 0U);
    }
    REQUIRE_FALSE(extensions.empty());
    for (const SourceExtension& e : extensions) {
        CHECK(e.netId == WACN);
        CHECK(e.sysId == SYS_B);
        CHECK(e.unitId == HOME_UNIT_B);
    }
    CHECK(others == 0U);
    CHECK(world.hostA1.airedLDU1Words().empty());
}

TEST_CASE("P25 trunked roaming loopback: a roamer's call to a unit of its home is permitted on both voice channels",
    "[p25][roaming][roamloop][voicech][u2u]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    world.clearAll();

    // the roamer asks for a call to the home unit by its full identity; the home site asks the unit to answer
    world.hostA1.select();
    REQUIRE(HostTestHooks::p25ProcessAMBT(*world.hostA1.control,
        extendedUnitRequest(TSBKO::IOSP_UU_VCH, wuid, WACN, SYS_B, HOME_UNIT_B)));
    REQUIRE(world.fabric.pump());
    world.drainAll();
    REQUIRE_FALSE(world.hostB1.aired(TSBKO::IOSP_UU_ANS).empty());
    world.clearAll();

    // the home unit proceeds: both control channels grant and permit their voice channel hosts
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    uuAnswerResponse(HOME_UNIT_B, ROAMER, ResponseCode::ANS_PROCEED, raw);
    REQUIRE(world.hostB1.rf(raw));
    REQUIRE(world.fabric.pump());
    world.drainAll();

    CHECK(world.hostA1.aired(TSBKO::OSP_DENY_RSP).empty());
    CHECK(world.hostB1.aired(TSBKO::OSP_DENY_RSP).empty());
    CHECK(HostTestHooks::p25IsU2UGranted(*world.hostA1.control, wuid, 0U));
    CHECK(HostTestHooks::p25IsU2UGranted(*world.hostB1.control, ROAMER, HOME_UNIT_B));

    // each voice channel host holds the call's permit: at the calling site under the roamer's WUID (the called unit has no
    //  address there), at the called site under the home unit
    uint32_t srcA = 0U, dstA = 0U, srcB = 0U, dstB = 0U;
    HostTestHooks::p25PermittedUnitAddresses(*world.hostA2.control, srcA, dstA);
    HostTestHooks::p25PermittedUnitAddresses(*world.hostB2.control, srcB, dstB);
    CHECK(HostTestHooks::p25PermittedDstId(*world.hostA2.control) == wuid);
    CHECK(dstA == wuid);
    CHECK(srcA == 0U);
    CHECK(HostTestHooks::p25PermittedDstId(*world.hostB2.control) == HOME_UNIT_B);
    CHECK(srcB == ROAMER);
    CHECK(dstB == HOME_UNIT_B);

    // the roamer keys up on the calling voice channel: its radio addresses the called unit as the grant named it
    world.fabric.trace.clear();
    REQUIRE(world.talk(world.hostA2, wuid, 0U, false, 8U, WACN, SYS_B, ROAMER, true));
    REQUIRE(world.fabric.advance(1000U));
    world.drainAll();

    // the voice channel names both parties by their home identity, the talker and the listener flagged
    const std::vector<NetVoice> toFne = tracedVoice(world.fabric.trace, HOST_A2_PORT, FNE_A_PORT);
    REQUIRE(toFne.size() >= 14U);
    for (const NetVoice& v : toFne) {
        if (v.duid == DUID::TDU || v.duid == DUID::TDULC) {
            continue;
        }
        CHECK(v.srcId == ROAMER);
        CHECK(v.dstId == HOME_UNIT_B);
        CHECK(v.sysId == SYS_B);
        CHECK(v.netId == WACN);
        CHECK(v.controlByte == (network::NET_CTRL_U2U | network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
    }

    // the home site airs the roamer as a unit of its own system calling the home unit: abbreviated private call LC 3, no
    //  S and no extension
    std::vector<VoiceUser> users;
    std::vector<SourceExtension> extensions;
    uint32_t others = 0U, paired = 0U;
    classifyWords(world.hostB2.airedLDU1Words(), users, extensions, others, paired);
    REQUIRE(users.size() >= 6U);
    for (const VoiceUser& u : users) {
        CHECK(u.lco == LCO::PRIVATE);
        CHECK(u.target == HOME_UNIT_B);
        CHECK(u.source == ROAMER);
    }
    CHECK(extensions.empty());
    CHECK(others == 0U);
}

TEST_CASE("P25 trunked roaming loopback: the calling voice channel of a roamer's unit call keeps its control channel grant alive",
    "[p25][roaming][roamloop][voicech][u2u]")
{
    using namespace p25::defines;

    // the roamer's radio addresses the called home unit as 0 (it has no address at the calling site) while the control
    //  channel holds the grant under the roamer's WUID, the permit's destination: the voice channel touches the grant
    //  the control channel holds
    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    world.hostA1.select();
    REQUIRE(HostTestHooks::p25ProcessAMBT(*world.hostA1.control,
        extendedUnitRequest(TSBKO::IOSP_UU_VCH, wuid, WACN, SYS_B, HOME_UNIT_B)));
    REQUIRE(world.fabric.pump());
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    uuAnswerResponse(HOME_UNIT_B, ROAMER, ResponseCode::ANS_PROCEED, raw);
    REQUIRE(world.hostB1.rf(raw));
    REQUIRE(world.fabric.pump());
    world.drainAll();
    REQUIRE(HostTestHooks::p25IsU2UGranted(*world.hostA1.control, wuid, 0U));

    LoopbackHost::rpcLog().clear();
    REQUIRE(world.talk(world.hostA2, wuid, 0U, false, 4U, WACN, SYS_B, ROAMER, true));

    uint32_t touches = 0U, refused = 0U;
    for (const LoopbackHost::RpcMessage& message : LoopbackHost::rpcLog()) {
        if (message.from == HOST_A1_RPC && message.to == HOST_A2_RPC && message.function == (RPC_TOUCH_P25_TG | RPC_REPLY_FUNC)) {
            touches++;
            refused += (message.status != network::NetRPC::OK) ? 1U : 0U;
        }
    }
    CHECK(touches == 4U);
    CHECK(refused == 0U);
    CHECK(HostTestHooks::p25IsU2UGranted(*world.hostA1.control, wuid, 0U));
}

TEST_CASE("P25 trunked roaming loopback: the calling voice channel of a roamer's unit call names its terminator and keeps the grant for the reply",
    "[p25][roaming][roamloop][voicech][u2u]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.placeRoamerCall(wuid));
    REQUIRE(world.talk(world.hostA2, wuid, 0U, false, 4U, WACN, SYS_B, ROAMER, true));
    world.fabric.trace.clear();
    LoopbackHost::rpcLog().clear();

    REQUIRE(world.hostA2.rfTDU());
    REQUIRE(world.fabric.pump());
    REQUIRE(world.fabric.advance(1000U));
    world.drainAll();

    // the terminator names both parties by their home identity, as the call's voice did
    const std::vector<NetVoice> ended = tracedVoice(world.fabric.trace, HOST_A2_PORT, FNE_A_PORT);
    REQUIRE(ended.size() == 1U);
    CHECK(ended[0U].duid == DUID::TDU);
    CHECK(ended[0U].srcId == ROAMER);
    CHECK(ended[0U].dstId == HOME_UNIT_B);
    CHECK(ended[0U].sysId == SYS_B);
    CHECK(ended[0U].netId == WACN);
    CHECK((ended[0U].controlByte & (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID)) ==
        (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));

    // the release names the grant the control channel holds, which keeps it for the other party's reply (message
    //  trunking of a unit-to-unit call)
    uint32_t releases = 0U, refused = 0U;
    for (const LoopbackHost::RpcMessage& message : LoopbackHost::rpcLog()) {
        if (message.from == HOST_A1_RPC && message.to == HOST_A2_RPC && message.function == (RPC_RELEASE_P25_TG | RPC_REPLY_FUNC)) {
            releases++;
            refused += (message.status != network::NetRPC::OK) ? 1U : 0U;
        }
    }
    CHECK(releases == 1U);
    CHECK(refused == 0U);
    CHECK(HostTestHooks::p25IsU2UGranted(*world.hostA1.control, wuid, 0U));
    CHECK(HostTestHooks::p25PermittedDstId(*world.hostA2.control) == wuid);
}

TEST_CASE("P25 trunked roaming loopback: the terminator of a roamer's unit call is carried to the called unit's sites by the FNEs",
    "[p25][roaming][roamloop][voicech][u2u]")
{
    using namespace p25::defines;

    // a unit-to-unit terminator carries no unit-to-unit flag on the network (as on a non-roaming call); the roaming call
    //  record, not the header flag, maps it to its call, so it follows the call's voice to the called party's sites
    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.placeRoamerCall(wuid));
    REQUIRE(world.talk(world.hostA2, wuid, 0U, false, 4U, WACN, SYS_B, ROAMER, true));
    world.fabric.trace.clear();

    REQUIRE(world.hostA2.rfTDU());
    REQUIRE(world.fabric.pump());
    world.drainAll();

    // the terminator crosses the system link and reaches the called unit's voice channel, naming the parties as the
    //  called system sees them, the roamer by its home identity
    const std::vector<NetVoice> overLink = tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT);
    REQUIRE(overLink.size() == 1U);
    CHECK(overLink[0U].duid == DUID::TDU);
    CHECK(overLink[0U].srcId == ROAMER);
    CHECK(overLink[0U].dstId == HOME_UNIT_B);
    CHECK((overLink[0U].controlByte & network::NET_CTRL_U2U) == network::NET_CTRL_U2U);

    size_t heard = 0U;
    for (uint16_t port : { HOST_B1_PORT, HOST_B2_PORT }) {
        const std::vector<NetVoice> delivered = tracedVoice(world.fabric.trace, FNE_B_PORT, port);
        heard += delivered.size();
        for (const NetVoice& v : delivered) {
            CHECK(v.duid == DUID::TDU);
            CHECK(v.dstId == HOME_UNIT_B);
        }
    }
    CHECK(heard >= 1U);
}

TEST_CASE("P25 trunked roaming loopback: the terminator of the called unit's reply is carried to the roamer's sites by the FNEs",
    "[p25][roaming][roamloop][voicech][u2u]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.placeRoamerCall(wuid));
    REQUIRE(world.talk(world.hostB2, HOME_UNIT_B, ROAMER, false, 4U, WACN, SYS_B, HOME_UNIT_B, true));
    world.fabric.trace.clear();

    REQUIRE(world.hostB2.rfTDU());
    REQUIRE(world.fabric.pump());
    world.drainAll();

    // the called site's terminator crosses the system link to the calling site's FNE (the link's own port is the called
    //  system's end of it) and reaches the calling voice channel
    const std::vector<NetVoice> overLink = tracedVoice(world.fabric.trace, LINK_B_PORT, FNE_A_PORT);
    REQUIRE(overLink.size() == 1U);
    CHECK(overLink[0U].duid == DUID::TDU);
    CHECK((overLink[0U].controlByte & network::NET_CTRL_U2U) == network::NET_CTRL_U2U);
    const std::vector<NetVoice> atRoamer = tracedVoice(world.fabric.trace, FNE_A_PORT, HOST_A2_PORT);
    REQUIRE(atRoamer.size() == 1U);
    CHECK(atRoamer[0U].duid == DUID::TDU);
    CHECK(atRoamer[0U].srcId == HOME_UNIT_B);
}

TEST_CASE("P25 trunked roaming loopback: the calling voice channel keeps the grant alive while it airs the home unit's reply",
    "[p25][roaming][roamloop][voicech][u2u]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.placeRoamerCall(wuid));
    LoopbackHost::rpcLog().clear();

    REQUIRE(world.talk(world.hostB2, HOME_UNIT_B, ROAMER, false, 4U, WACN, SYS_B, HOME_UNIT_B, true));
    REQUIRE(world.fabric.advance(1000U));
    world.drainAll();

    // the calling site's voice channel touches the grant its control channel holds, never refused
    uint32_t touches = 0U, refused = 0U;
    for (const LoopbackHost::RpcMessage& message : LoopbackHost::rpcLog()) {
        if (message.from == HOST_A1_RPC && message.to == HOST_A2_RPC && message.function == (RPC_TOUCH_P25_TG | RPC_REPLY_FUNC)) {
            touches++;
            refused += (message.status != network::NetRPC::OK) ? 1U : 0U;
        }
    }
    CHECK(touches > 0U);
    CHECK(refused == 0U);
    CHECK(HostTestHooks::p25IsU2UGranted(*world.hostA1.control, wuid, 0U));
}

TEST_CASE("P25 trunked roaming loopback: a home unit's voice in a call with a roamer is aired to the roamer by the calling voice channel",
    "[p25][roaming][roamloop][voicech][u2u]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.placeRoamerCall(wuid));
    world.clearAll();
    world.fabric.trace.clear();

    // the called unit keys up on the called voice channel; its radio addresses the roamer as the site's grant named it
    REQUIRE(world.talk(world.hostB2, HOME_UNIT_B, ROAMER, false, 8U, WACN, SYS_B, HOME_UNIT_B, true));
    REQUIRE(world.fabric.advance(1000U));
    world.drainAll();

    // the called site names the unit as a unit of its own system, the roamer by its home Unit ID
    const std::vector<NetVoice> toFne = tracedVoice(world.fabric.trace, HOST_B2_PORT, FNE_B_PORT);
    REQUIRE(toFne.size() >= 14U);
    for (const NetVoice& v : toFne) {
        if (v.duid == DUID::TDU || v.duid == DUID::TDULC) {
            continue;
        }
        CHECK(v.srcId == HOME_UNIT_B);
        CHECK(v.dstId == ROAMER);
        CHECK((v.controlByte & network::NET_CTRL_U2U) != 0U);
    }

    // the calling site airs the home unit, which has no address there, as source 0 flagged S: LCO 10 with the roamer's WUID
    //  as the target and the home Unit ID as Source ID, followed by the Source ID Extension with the home identity
    std::vector<VoiceUser> users;
    std::vector<SourceExtension> extensions;
    uint32_t others = 0U, paired = 0U;
    classifyWords(world.hostA2.airedLDU1Words(), users, extensions, others, paired);
    REQUIRE(users.size() >= 3U);
    for (const VoiceUser& u : users) {
        CHECK(u.lco == LCO::PRIVATE_EXT);
        CHECK(u.explicitSource);
        CHECK(u.target == wuid);
        CHECK(u.source == HOME_UNIT_B);
    }
    REQUIRE_FALSE(extensions.empty());
    for (const SourceExtension& e : extensions) {
        CHECK(e.netId == WACN);
        CHECK(e.sysId == SYS_B);
        CHECK(e.unitId == HOME_UNIT_B);
    }
    CHECK(others == 0U);
}

TEST_CASE("P25 trunked roaming loopback: a roamer keying up on a voice channel without a permit is not carried",
    "[p25][roaming][roamloop][voicech][group][deny]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.affiliateOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B, GROUP_B));
    world.clearAll();
    world.fabric.trace.clear();
    REQUIRE(HostTestHooks::p25PermittedDstId(*world.hostA2.control) == 0U);

    // no grant was asked for or given: the voice channel refuses the transmission and nothing reaches any FNE
    CHECK_FALSE(world.talk(world.hostA2, wuid, WGID_A, false, 4U));
    CHECK(tracedVoice(world.fabric.trace, HOST_A2_PORT).empty());
    CHECK(tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT).empty());
    CHECK(tracedVoice(world.fabric.trace, FNE_B_PORT).empty());
    CHECK(world.hostA2.airedLDU1Words().empty());
    CHECK(world.hostB1.airedLDU1Words().empty());
    CHECK(world.hostB2.airedLDU1Words().empty());
    CHECK(world.hostA1.airedLDU1Words().empty());
    CHECK_FALSE(HostTestHooks::p25IsGranted(*world.hostA1.control, WGID_A));
}

TEST_CASE("P25 trunked roaming loopback: a roamer whose WUID lapsed is refused a voice channel and its voice is not carried",
    "[p25][roaming][roamloop][voicech][group][deny]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.affiliateRoamerAtA(wuid));
    REQUIRE(world.registerOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B));
    REQUIRE(world.affiliateOwnUnit(world.hostB1, SYS_B, HOME_UNIT_B, GROUP_B));

    // the unit registration times out: the WUID goes back to the pool and the FNE forgets the roamer
    HostTestHooks::p25UnitDereg(*world.hostA1.control, wuid, true);
    REQUIRE(world.fabric.pump());
    world.clearAll();
    world.fabric.trace.clear();

    // the radio keeps using its WUID: the site commands it to register again (an unassigned WUID must re-register) and
    //  grants nothing, so no voice channel is permitted
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    groupVoiceRequest(wuid, WGID_A, raw);
    REQUIRE(world.hostA1.rf(raw));
    REQUIRE(world.fabric.pump());
    world.drainAll();

    const std::vector<std::vector<uint8_t>> command = world.hostA1.aired(TSBKO::OSP_U_REG_CMD);
    REQUIRE_FALSE(command.empty());
    CHECK(get24(command.back(), 4U) == wuid);                                  // target; octets 7-9 are the system source address
    CHECK(world.hostA1.aired(TSBKO::IOSP_GRP_VCH).empty());
    CHECK_FALSE(HostTestHooks::p25IsGranted(*world.hostA1.control, WGID_A));
    CHECK(HostTestHooks::p25PermittedDstId(*world.hostA2.control) == 0U);

    // and what it sends on the voice channel is not carried anywhere
    CHECK_FALSE(world.talk(world.hostA2, wuid, WGID_A, false, 4U));
    CHECK(tracedVoice(world.fabric.trace, HOST_A2_PORT).empty());
    CHECK(tracedVoice(world.fabric.trace, FNE_B_PORT).empty());
    CHECK(world.hostB2.airedLDU1Words().empty());
}

TEST_CASE("P25 trunked roaming loopback: an operator's inhibit of a roamer is aired on the control channel of a site with a voice channel",
    "[p25][roaming][roamloop][voicech][sd][inhibit]")
{
    using namespace p25::defines;

    TrunkedSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid != 0U);

    // system A lets its control channel host originate an operator's request; the roamer's home accepts system A's inhibits
    REQUIRE(world.fneA.loadRoamingConfig("p25RoamingOperatorPeers:\n  - 1001\n"));
    REQUIRE(world.fneB.loadRoamingConfig("p25RoamingGroupSystems:\n  - netId: \"DEE00\"\n    sysId: \"13B\"\n    talkgroups:\n"
        "      - 4001\np25RoamingInhibitSystems:\n  - netId: \"DEE00\"\n    sysId: \"13B\"\n"));
    world.clearAll();

    REQUIRE(world.hostA1.control->writeRF_OperatorExtFunc(ExtendedFunctions::INHIBIT, WUID_FNE, wuid));
    REQUIRE(world.fabric.pump());
    world.drainAll();
    CHECK(world.fneB.traffic.roaming()->isHomeUnitInhibited(ROAMER));

    // the home's delivery is aired on the control channel as the extended EXT_FNCT CMD to the WUID, naming system A's
    //  General FNE address as the source; the voice channel host airs nothing
    CHECK(world.hostA1.aired(TSBKO::IOSP_EXT_FNCT).empty());
    const std::vector<AirFrame> ext = world.hostA1.airedAMBT(TSBKO::IOSP_EXT_FNCT);
    REQUIRE_FALSE(ext.empty());
    REQUIRE(ext[0U].pduData.size() >= 7U);
    CHECK(ext[0U].pduHeader.getLLId() == wuid);
    CHECK(ext[0U].pduHeader.getAMBTField8() == ((WACN >> 12) & 0xFFU));
    CHECK(ext[0U].pduHeader.getAMBTField9() == ((WACN >> 4) & 0xFFU));
    CHECK(ext[0U].pduData[0U] == (uint8_t)(((WACN & 0x0FU) << 4) | ((SYS_A >> 8) & 0x0FU)));
    CHECK(ext[0U].pduData[1U] == (SYS_A & 0xFFU));
    CHECK(((uint32_t)ext[0U].pduData[2U] << 8 | ext[0U].pduData[3U]) == ExtendedFunctions::INHIBIT);
    CHECK(get24(ext[0U].pduData, 4U) == WUID_FNE);
    CHECK(world.hostA2.airedAMBT(TSBKO::IOSP_EXT_FNCT).empty());
    CHECK(world.hostA2.aired(TSBKO::IOSP_EXT_FNCT).empty());
    CHECK(world.hostB1.airedAMBT(TSBKO::IOSP_EXT_FNCT).empty());

    // the roamer's acknowledgement on the control channel ends the airing
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    extFunctionAck(ExtendedFunctions::INHIBIT_ACK, wuid, raw);
    REQUIRE(world.hostA1.rf(raw));
    REQUIRE(world.fabric.advance(200U));
    world.clearAll();
    REQUIRE(world.fabric.advance(5000U));
    world.drainAll();
    CHECK(world.hostA1.airedAMBT(TSBKO::IOSP_EXT_FNCT).empty());
    CHECK(world.fneB.traffic.roaming()->isHomeUnitInhibited(ROAMER));
}
