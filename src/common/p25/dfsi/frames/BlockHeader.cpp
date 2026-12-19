// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2024-2025 Bryan Biedenkapp, N2PLL
 *
 */
#include "common/p25/dfsi/frames/BlockHeader.h"
#include "common/p25/dfsi/DFSIDefines.h"
#include "common/Utils.h"
#include "common/Log.h"

#include <cassert>
#include <cstring>

using namespace p25;
using namespace p25::dfsi;
using namespace p25::dfsi::frames;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a instance of the BlockHeader class. */

BlockHeader::BlockHeader() :
    m_payloadType(true),
    m_blockType(BlockType::UNDEFINED),
    m_timestampOffset(0U),
    m_blockLength(0U)
{
    /* stub */
}

/* Initializes a instance of the BlockHeader class. */

BlockHeader::BlockHeader(uint8_t* data, bool verbose) :
    m_payloadType(true),
    m_blockType(BlockType::UNDEFINED),
    m_timestampOffset(0U),
    m_blockLength(0U)
{
    decode(data, verbose);
}

/* Decode a block header frame. */

bool BlockHeader::decode(const uint8_t* data, bool verbose)
{
    assert(data != nullptr);

    m_payloadType = (data[0U] & 0x80U) == 0x80U;                // Payload Type
    m_blockType = (BlockType::E)(data[0U] & 0x7FU);             // Block Type

    // The verbose form is E (1), BT (7), TSO (14) and BL (10) bits (TIA-102.BAHA-A, TIA-102.BACA-B 4.2.2).
    // Only it holds more than the first octet, so a compact header is never read past it.
    if (verbose) {
        uint32_t value = GET_UINT32(data, 0U);

        m_timestampOffset = (uint16_t)((value >> 10) & 0x3FFFU); // Timestamp Offset
        m_blockLength = (uint16_t)(value & 0x3FFU);              // Block Length
    }

    return true;
}

/* Encode a block header frame. */

void BlockHeader::encode(uint8_t* data, bool verbose)
{
    assert(data != nullptr);

    if (!verbose) {
        data[0U] = (uint8_t)((m_payloadType ? 0x80U : 0x00U) +  // Payload Type
            ((uint8_t)m_blockType & 0x7FU));                    // Block Type
    }
    else {
        uint32_t value = 0U;

        value = (uint8_t)((m_payloadType ? 0x80U : 0x00U) +     // Payload Type
            ((uint8_t)m_blockType & 0x7FU));                    // Block Type
        value = (value << 14) + (m_timestampOffset & 0x3FFFU);  // Timestamp Offset
        value = (value << 10) + (m_blockLength & 0x3FFU);       // Block Length

        SET_UINT32(value, data, 0U);
    }
}
