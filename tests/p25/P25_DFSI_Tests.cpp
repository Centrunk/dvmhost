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
#include "common/p25/P25Defines.h"
#include "common/p25/dfsi/DFSIDefines.h"
#include "common/p25/dfsi/frames/BlockHeader.h"
#include "common/p25/dfsi/frames/StartOfStream.h"
#include "common/p25/dfsi/frames/FullRateVoice.h"

#include <catch2/catch_test_macros.hpp>

#include <cstring>

using namespace p25;
using namespace p25::defines;
using namespace p25::dfsi;
using namespace p25::dfsi::defines;
using namespace p25::dfsi::frames;

TEST_CASE("DFSI StartOfStream and FullRateVoice encode/decode round-trips", "[p25][dfsi][frames]")
{
    SECTION("StartOfStream preserves NID and low nibble error count") {
        StartOfStream tx;
        tx.setNID(0xA55AU);
        tx.setErrorCount(0x1DU);

        uint8_t buffer[StartOfStream::LENGTH] = { 0U };
        tx.encode(buffer);

        StartOfStream rx;
        REQUIRE(rx.decode(buffer));

        REQUIRE(rx.getNID() == 0xA55AU);
        REQUIRE(rx.getErrorCount() == 0x0DU);
    }

    SECTION("FullRateVoice LDU1 voice3 includes four additional bytes") {
        FullRateVoice tx;
        tx.setFrameType(DFSIFrameType::LDU1_VOICE3);
        tx.setTotalErrors(5U);
        tx.setMuteFrame(true);
        tx.setLostFrame(false);
        tx.setSuperframeCnt(2U);
        tx.setBusy(DFSI_BUSY_BITS_BUSY);

        for (uint8_t i = 0U; i < FullRateVoice::IMBE_BUF_LEN; i++)
            tx.imbeData[i] = (uint8_t)(0x20U + i);

        tx.additionalData[0U] = 0x11U;
        tx.additionalData[1U] = 0x22U;
        tx.additionalData[2U] = 0x33U;
        tx.additionalData[3U] = 0x44U;

        uint8_t buffer[FullRateVoice::LENGTH] = { 0U };
        tx.encode(buffer);

        FullRateVoice rx;
        REQUIRE(rx.decode(buffer));

        REQUIRE(rx.getFrameType() == DFSIFrameType::LDU1_VOICE3);
        REQUIRE(rx.getLength() == FullRateVoice::LENGTH);
        REQUIRE(rx.getTotalErrors() == 5U);
        REQUIRE(rx.getMuteFrame() == true);
        REQUIRE(rx.getLostFrame() == false);
        REQUIRE(rx.getSuperframeCnt() == 2U);
        REQUIRE(rx.getBusy() == DFSI_BUSY_BITS_BUSY);
        REQUIRE(::memcmp(rx.imbeData, tx.imbeData, FullRateVoice::IMBE_BUF_LEN) == 0);
        REQUIRE(::memcmp(rx.additionalData, tx.additionalData, FullRateVoice::ADDITIONAL_LENGTH) == 0);
    }

    SECTION("FullRateVoice LDU1 voice9 uses three-byte additional payload") {
        FullRateVoice tx;
        tx.setFrameType(DFSIFrameType::LDU1_VOICE9);
        tx.setTotalErrors(1U);
        tx.setMuteFrame(false);
        tx.setLostFrame(true);
        tx.setSuperframeCnt(1U);
        tx.setBusy(DFSI_BUSY_BITS_INBOUND);

        for (uint8_t i = 0U; i < FullRateVoice::IMBE_BUF_LEN; i++)
            tx.imbeData[i] = (uint8_t)(0x40U + i);

        tx.additionalData[0U] = 0xAAU;
        tx.additionalData[1U] = 0xBBU;
        tx.additionalData[2U] = 0xCCU;
        tx.additionalData[3U] = 0xDDU;

        uint8_t buffer[FullRateVoice::LENGTH_918] = { 0U };
        tx.encode(buffer);

        FullRateVoice rx;
        REQUIRE(rx.decode(buffer));

        REQUIRE(rx.getFrameType() == DFSIFrameType::LDU1_VOICE9);
        REQUIRE(rx.getLength() == FullRateVoice::LENGTH_918);
        REQUIRE(rx.additionalData != nullptr);
        REQUIRE(rx.additionalData[0U] == 0xAAU);
        REQUIRE(rx.additionalData[1U] == 0xBBU);
        REQUIRE(rx.additionalData[2U] == 0xCCU);
        REQUIRE(rx.additionalData[3U] == 0x00U);
    }

    SECTION("FullRateVoice LDU1 voice2 has no additional payload") {
        FullRateVoice tx;
        tx.setFrameType(DFSIFrameType::LDU1_VOICE2);
        tx.setTotalErrors(7U);
        tx.setMuteFrame(false);
        tx.setLostFrame(false);
        tx.setSuperframeCnt(3U);
        tx.setBusy(DFSI_BUSY_BITS_IDLE);

        for (uint8_t i = 0U; i < FullRateVoice::IMBE_BUF_LEN; i++)
            tx.imbeData[i] = (uint8_t)(0x60U + i);

        uint8_t buffer[FullRateVoice::LENGTH_121011] = { 0U };
        tx.encode(buffer);

        FullRateVoice rx;
        REQUIRE(rx.decode(buffer));

        REQUIRE(rx.getFrameType() == DFSIFrameType::LDU1_VOICE2);
        REQUIRE(rx.getLength() == FullRateVoice::LENGTH_121011);
        REQUIRE(rx.additionalData == nullptr);
    }
}

TEST_CASE("DFSI PDU wire lengths follow known captures", "[p25][dfsi][pdu]")
{
    constexpr uint32_t headerPrefix = DFSI_MOT_START_LEN +
        P25_PDU_HEADER_LENGTH_BYTES + DFSI_PDU_RESERVED_LENGTH_BYTES;

    REQUIRE(DFSI_MAX_PDU_BLOCKS == 33U);
    REQUIRE(DFSI_PDU_UNCONFIRMED_BLOCK_LENGTH_BYTES == 13U);
    REQUIRE(DFSI_PDU_CONFIRMED_BLOCK_LENGTH_BYTES == 18U);

    // HDEND12/18: embedded start, header + SQ, three blocks.
    REQUIRE(headerPrefix + (3U * DFSI_PDU_UNCONFIRMED_BLOCK_LENGTH_BYTES) +
        DFSI_PDU_END_METADATA_LENGTH_BYTES == 63U);
    REQUIRE(headerPrefix + (3U * DFSI_PDU_CONFIRMED_BLOCK_LENGTH_BYTES) +
        DFSI_PDU_END_METADATA_LENGTH_BYTES == 78U);

    // HDR12/18: embedded start, header, three blocks.
    REQUIRE(headerPrefix + (3U * DFSI_PDU_UNCONFIRMED_BLOCK_LENGTH_BYTES) + 1U == 62U);
    REQUIRE(headerPrefix + (3U * DFSI_PDU_CONFIRMED_BLOCK_LENGTH_BYTES) + 1U == 77U);

    // Four-block middle and END packets.
    REQUIRE(1U + (4U * DFSI_PDU_UNCONFIRMED_BLOCK_LENGTH_BYTES) + 1U == 54U);
    REQUIRE(1U + (4U * DFSI_PDU_CONFIRMED_BLOCK_LENGTH_BYTES) + 1U == 74U);
    REQUIRE(1U + (4U * DFSI_PDU_UNCONFIRMED_BLOCK_LENGTH_BYTES) +
        DFSI_PDU_END_METADATA_LENGTH_BYTES == 55U);
    REQUIRE(1U + (4U * DFSI_PDU_CONFIRMED_BLOCK_LENGTH_BYTES) +
        DFSI_PDU_END_METADATA_LENGTH_BYTES == 75U);
}

TEST_CASE("DFSI verbose block header follows the documented field layout", "[p25][dfsi][frames]")
{
    // Verbose block header: E (1 bit), block type (7), timestamp offset (14), block length (10)
    // (TIA-102.BAHA-A, TIA-102.BACA-B 4.2.2). Expected octets are packed by hand from documented
    // field values: the TIA-102.CACC 11.1 block headers (E set, offset 0) and the 160 / 320 offsets
    // TIA-102.BACA-B 4.2.2 gives the second and third full rate voice blocks of a packet.
    struct Vector {
        uint8_t blockType;
        uint16_t timestampOffset;
        uint16_t blockLength;
        uint8_t octets[BlockHeader::VERBOSE_LENGTH];
    };

    const Vector vectors[] = {
        { 0x01U, 0U, 4U, { 0x81U, 0x00U, 0x00U, 0x04U } },      // packet type block
        { 0x0BU, 0U, 8U, { 0x8BU, 0x00U, 0x00U, 0x08U } },      // RF PTT control word block
        { 0x05U, 0U, 18U, { 0x85U, 0x00U, 0x00U, 0x12U } },     // full rate ISSI header word block
        { 0x00U, 160U, 14U, { 0x80U, 0x02U, 0x80U, 0x0EU } },   // second full rate voice block
        { 0x00U, 320U, 14U, { 0x80U, 0x05U, 0x00U, 0x0EU } }    // third full rate voice block
    };

    SECTION("Encode produces the documented octets") {
        for (const Vector& v : vectors) {
            BlockHeader tx;
            tx.setPayloadType(true);
            tx.setBlockType((BlockType::E)v.blockType);
            tx.setTimestampOffset(v.timestampOffset);
            tx.setBlockLength(v.blockLength);

            uint8_t buffer[BlockHeader::VERBOSE_LENGTH] = { 0U };
            tx.encode(buffer, true);

            REQUIRE(::memcmp(buffer, v.octets, BlockHeader::VERBOSE_LENGTH) == 0);
        }
    }

    SECTION("Decode recovers the documented fields") {
        for (const Vector& v : vectors) {
            BlockHeader rx;
            REQUIRE(rx.decode(v.octets, true));

            REQUIRE(rx.getPayloadType());
            REQUIRE((uint8_t)rx.getBlockType() == v.blockType);
            REQUIRE(rx.getTimestampOffset() == v.timestampOffset);
            REQUIRE(rx.getBlockLength() == v.blockLength);
        }
    }

    SECTION("Maximum field values occupy exactly their widths") {
        const uint8_t allOnes[BlockHeader::VERBOSE_LENGTH] = { 0xFFU, 0xFFU, 0xFFU, 0xFFU };

        BlockHeader rx;
        REQUIRE(rx.decode(allOnes, true));
        REQUIRE(rx.getPayloadType());
        REQUIRE((uint8_t)rx.getBlockType() == 0x7FU);
        REQUIRE(rx.getTimestampOffset() == 0x3FFFU);
        REQUIRE(rx.getBlockLength() == 0x3FFU);

        // a maximum offset with E clear and every other field zero touches neither neighbour
        BlockHeader tx;
        tx.setPayloadType(false);
        tx.setBlockType(BlockType::FULL_RATE_VOICE);
        tx.setTimestampOffset(0x3FFFU);
        tx.setBlockLength(0U);

        uint8_t buffer[BlockHeader::VERBOSE_LENGTH] = { 0U };
        tx.encode(buffer, true);

        const uint8_t expected[BlockHeader::VERBOSE_LENGTH] = { 0x00U, 0xFFU, 0xFCU, 0x00U };
        REQUIRE(::memcmp(buffer, expected, BlockHeader::VERBOSE_LENGTH) == 0);
    }

    SECTION("Values one past a field width do not spill into the neighbouring field") {
        BlockHeader tx;
        tx.setPayloadType(true);
        tx.setBlockType(BlockType::FULL_RATE_VOICE);
        tx.setTimestampOffset(0x4000U);
        tx.setBlockLength(0x400U);

        uint8_t buffer[BlockHeader::VERBOSE_LENGTH] = { 0U };
        tx.encode(buffer, true);

        const uint8_t expected[BlockHeader::VERBOSE_LENGTH] = { 0x80U, 0x00U, 0x00U, 0x00U };
        REQUIRE(::memcmp(buffer, expected, BlockHeader::VERBOSE_LENGTH) == 0);
    }

    SECTION("Compact form uses only the first octet") {
        BlockHeader tx;
        tx.setPayloadType(true);
        tx.setBlockType(BlockType::START_OF_STREAM);
        tx.setTimestampOffset(0x3FFFU);
        tx.setBlockLength(0x3FFU);

        uint8_t buffer[BlockHeader::VERBOSE_LENGTH] = { 0x00U, 0xAAU, 0xAAU, 0xAAU };
        tx.encode(buffer, false);

        const uint8_t expected[BlockHeader::VERBOSE_LENGTH] = { 0x89U, 0xAAU, 0xAAU, 0xAAU };
        REQUIRE(::memcmp(buffer, expected, BlockHeader::VERBOSE_LENGTH) == 0);

        // a one-octet buffer is a complete compact header
        const uint8_t compact[BlockHeader::LENGTH] = { 0x0AU };

        BlockHeader rx;
        REQUIRE(rx.decode(compact, false));
        REQUIRE_FALSE(rx.getPayloadType());
        REQUIRE(rx.getBlockType() == BlockType::END_OF_STREAM);
        REQUIRE(rx.getTimestampOffset() == 0U);
        REQUIRE(rx.getBlockLength() == 0U);
    }
}
