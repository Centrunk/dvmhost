// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2022,2024,2026 Bryan Biedenkapp, N2PLL
 *
 */
#include "Defines.h"
#include "p25/lc/tsbk/mbt/MBT_IOSP_EXT_FNCT.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::lc;
using namespace p25::lc::tsbk;

#include <cassert>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the MBT_IOSP_EXT_FNCT class. */

MBT_IOSP_EXT_FNCT::MBT_IOSP_EXT_FNCT() : AMBT(),
    m_extendedFunction(ExtendedFunctions::CHECK),
    m_srcSystem(false),
    m_srcNetId(0U),
    m_srcSysId(0U)
{
    m_lco = TSBKO::IOSP_EXT_FNCT;
}

/* Decode a alternate trunking signalling block. */

bool MBT_IOSP_EXT_FNCT::decodeMBT(const data::DataHeader& dataHeader, const data::DataBlock* blocks)
{
    assert(blocks != nullptr);

    DECLARE_UINT8_ARRAY(pduUserData, P25_PDU_UNCONFIRMED_LENGTH_BYTES * dataHeader.getBlocksToFollow());

    bool ret = AMBT::decode(dataHeader, blocks, pduUserData);
    if (!ret)
        return false;

    ulong64_t tsbkValue = AMBT::toValue(dataHeader, pduUserData);

    // HACK: to get around the fact that Harris is encoding the P25C extended function in a non-standard way
    if (dataHeader.getMFId() == MFG_HARRIS) {
        // convert harris extended function to standard extended function
        uint16_t harrisExtendedFunction = (uint16_t)((tsbkValue >> 48) & 0xFFFFU);
        switch (harrisExtendedFunction) {
        case ExtendedFunctions::HARRIS_UNINHIBIT:
            m_extendedFunction = ExtendedFunctions::UNINHIBIT;
            break;
        case ExtendedFunctions::HARRIS_INHIBIT:
            m_extendedFunction = ExtendedFunctions::INHIBIT;
            break;
        default:
            m_extendedFunction = harrisExtendedFunction;
            break;
        }

        m_srcId = (uint32_t)((tsbkValue >> 8) & 0xFFFFFFU);                         // Argument
        m_dstId = dataHeader.getLLId();                                             // Target Radio Address

        return true;
    }

    m_netId = (uint32_t)((tsbkValue >> 44) & 0xFFFFFU);                             // Network ID
    m_sysId = (uint32_t)((tsbkValue >> 32) & 0xFFFU);                               // System ID
    m_extendedFunction = (uint32_t)((tsbkValue >> 16) & 0xFFFFU);                   // Extended Function
    m_srcId = (uint32_t)(((tsbkValue) & 0xFFFFU) << 8) +                            // Argument
        pduUserData[6U];
    m_dstId  = dataHeader.getLLId();                                                // Target Radio Address

    return true;
}

/* Encode a alternate trunking signalling block. */

void MBT_IOSP_EXT_FNCT::encodeMBT(data::DataHeader& dataHeader, uint8_t* pduUserData)
{
    assert(pduUserData != nullptr);

    // TIA-102.AABC-E 6.2.6.2: the (source) WACN ID and System ID qualify the Source ID the argument carries
    const uint32_t srcNetId = (m_srcSystem) ? m_srcNetId : s_siteData.netId();
    const uint32_t srcSysId = (m_srcSystem) ? m_srcSysId : s_siteData.sysId();

    dataHeader.setBlocksToFollow(1U);
    dataHeader.setAMBTField8((srcNetId >> 12) & 0xFFU);                             // Source Network ID (b19-b12)
    dataHeader.setAMBTField9((srcNetId >> 4) & 0xFFU);                              // Source Network ID (b11-b4)

    /** Block 1 */
    pduUserData[0U] = ((srcNetId & 0x0FU) << 4) +                                   // Source Network ID (b3-b0)
        ((srcSysId >> 8) & 0x0FU);                                                  // Source System ID (b11-b8)
    pduUserData[1U] = (srcSysId & 0xFFU);                                           // Source System ID (b7-b0)
    SET_UINT16((uint16_t)(m_extendedFunction & 0xFFFFU), pduUserData, 2U);          // Extended Function
    SET_UINT24(m_srcId, pduUserData, 4U);                                           // Argument

    AMBT::encode(dataHeader, pduUserData);

    // the header carries the Target Address; AMBT::encode() always places the source ID there
    dataHeader.setLLId(m_dstId);                                                    // Target Radio Address
}

/* Returns a string that represents the current TSBK. */

std::string MBT_IOSP_EXT_FNCT::toString(bool isp)
{
    return (isp) ? std::string("TSBKO, IOSP_EXT_FNCT (Extended Function Response)") :
        std::string("TSBKO, IOSP_EXT_FNCT (Extended Function Command)");
}

/* Names the system of the source, whose Source ID the argument carries. */

void MBT_IOSP_EXT_FNCT::setSrcSystem(uint32_t netId, uint32_t sysId)
{
    m_srcSystem = true;
    m_srcNetId = netId & 0xFFFFFU;
    m_srcSysId = sysId & 0xFFFU;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Internal helper to copy the the class. */

void MBT_IOSP_EXT_FNCT::copy(const MBT_IOSP_EXT_FNCT& data)
{
    TSBK::copy(data);

    m_extendedFunction = data.m_extendedFunction;
    m_srcSystem = data.m_srcSystem;
    m_srcNetId = data.m_srcNetId;
    m_srcSysId = data.m_srcSysId;
}
