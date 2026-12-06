// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 */
/**
 * @file RoamingLoopbackAir.h
 * @ingroup host_p25
 *
 * Independently encoded inbound trunking blocks and AMBTs, and readers of the aired link control words and of the
 * traced network voice, shared by the P25 roaming loopback tests of every site shape.
 */
#if !defined(__ROAMING_LOOPBACK_AIR_H__)
#define __ROAMING_LOOPBACK_AIR_H__

#include "p25/RoamingLoopback.h"
#include "common/edac/CRC.h"
#include "common/network/roaming/P25RoamingGroupCall.h"
#include "common/p25/data/DataBlock.h"

#include <catch2/catch_test_macros.hpp>

namespace roamloop
{
    namespace air
    {
        // ---------------------------------------------------------------------------
        //  Global Functions
        // ---------------------------------------------------------------------------

        /**
         * @brief Reads a big-endian 24-bit field.
         * @param[in] buffer Buffer.
         * @param offset Field offset.
         * @returns uint32_t Value.
         */
        inline uint32_t get24(const std::vector<uint8_t>& buffer, uint32_t offset)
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
        inline void unitRegRequest(uint32_t netId, uint32_t sysId, uint32_t unitId, uint8_t* raw)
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
        inline void groupAffRequest(uint32_t srcId, uint32_t sysId, uint32_t groupId, uint8_t* raw)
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
        inline void groupVoiceRequest(uint32_t srcId, uint32_t groupId, uint8_t* raw)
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
        inline void uuAnswerResponse(uint32_t responderId, uint32_t callerId, uint8_t response, uint8_t* raw)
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
        inline std::unique_ptr<p25::lc::AMBT> extendedUnitRequest(uint8_t opcode, uint32_t srcId, uint32_t netId, uint32_t sysId,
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
        inline std::unique_ptr<p25::lc::AMBT> extendedGroupAff(uint32_t srcId, uint32_t netId, uint32_t sysId, uint32_t groupId)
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
        inline void extFunctionAck(uint32_t function, uint32_t wuid, uint8_t* raw)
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

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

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

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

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

        // ---------------------------------------------------------------------------
        //  Global Functions
        // ---------------------------------------------------------------------------

        /**
         * @brief Classifies the link control words aired in the LDU1s of a call.
         * @param words Link control words (18 octets) in air order.
         * @param[out] users Voice-user words (LCO 0, LCO 3 and LCO 10) in air order.
         * @param[out] extensions Source ID Extension words (LCO 9) in air order.
         * @param[out] others Count of any other link control word.
         * @param[out] pairedWithExtension Count of the voice-user words an LCO 9 word immediately follows.
         */
        inline void classifyWords(const std::vector<std::vector<uint8_t>>& words, std::vector<VoiceUser>& users,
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

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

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

        // ---------------------------------------------------------------------------
        //  Global Functions
        // ---------------------------------------------------------------------------

        /**
         * @brief Lists the P25 voice messages (LDU1, LDU2, TDU and TDU with link control) the traced datagrams carried.
         * @param trace Fabric trace.
         * @param from Loopback port of the sender, or 0 for any.
         * @param to Loopback port of the receiver, or 0 for any.
         * @returns std::vector<NetVoice> Voice messages in delivery order.
         */
        inline std::vector<NetVoice> tracedVoice(const std::vector<LoopbackFabric::Trace>& trace, uint16_t from = 0U, uint16_t to = 0U)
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

        /**
         * @brief Lists the group call control messages (ROAMING sub-functions 0x50 - 0x5F, the two site host messages
         *  included) the traced datagrams carried, decoded.
         * @param trace Fabric trace.
         * @param from Loopback port of the sender, or 0 for any.
         * @param to Loopback port of the receiver, or 0 for any.
         * @param subFunc ROAMING sub-function to list, or 0 for every group call sub-function.
         * @returns std::vector<network::roaming::GroupCallMessage> Messages in delivery order.
         */
        inline std::vector<network::roaming::GroupCallMessage> tracedGroupCall(const std::vector<LoopbackFabric::Trace>& trace,
            uint16_t from = 0U, uint16_t to = 0U, uint8_t subFunc = 0U)
        {
            using namespace network::roaming;

            // the FNE function octets follow the RTP header; the ROAMING message follows the RTP, RTP extension and FNE headers
            const size_t functionOffset = RTP_HEADER_LENGTH_BYTES + 6U;
            const size_t messageOffset = RTP_HEADER_LENGTH_BYTES + RTP_EXTENSION_HEADER_LENGTH_BYTES + RTP_FNE_HEADER_LENGTH_BYTES;
            std::vector<GroupCallMessage> messages;
            for (const LoopbackFabric::Trace& datagram : trace) {
                if (datagram.data.size() <= messageOffset || (from != 0U && datagram.from != from) || (to != 0U && datagram.to != to) ||
                    datagram.data[functionOffset] != network::NET_FUNC::ROAMING) {
                    continue;
                }

                const uint8_t sub = datagram.data[functionOffset + 1U];
                if (!P25RoamingGroupCall::isGroupCallSubFunc(sub) || (subFunc != 0U && sub != subFunc)) {
                    continue;
                }

                GroupCallMessage msg;
                if (P25RoamingGroupCall::decode(sub, datagram.data.data() + messageOffset,
                    (uint32_t)(datagram.data.size() - messageOffset), msg) == RoamDecode::OK) {
                    messages.push_back(msg);
                }
            }

            return messages;
        }
    } // namespace air
} // namespace roamloop

#endif // __ROAMING_LOOPBACK_AIR_H__
