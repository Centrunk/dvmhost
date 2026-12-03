// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2025 Bryan Biedenkapp, N2PLL
 *
 */
#include "Defines.h"
#include "p25/lc/tsbk/mbt/MBT_OSP_UU_VCH_GRANT.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::lc;
using namespace p25::lc::tsbk;

#include <cassert>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the MBT_OSP_UU_VCH_GRANT class. */

MBT_OSP_UU_VCH_GRANT::MBT_OSP_UU_VCH_GRANT() : AMBT(),
    m_forceChannelId(false),
    m_rxGrpVchId(0U),
    m_rxGrpVchNo(0U),
    m_srcIdentity(false),
    m_srcNetId(0U),
    m_srcSysId(0U),
    m_srcUnitId(0U),
    m_dstIdentity(false),
    m_dstNetId(0U),
    m_dstSysId(0U),
    m_dstUnitId(0U)
{
    m_lco = TSBKO::IOSP_UU_VCH;
}

/* Decode a alternate trunking signalling block. */

bool MBT_OSP_UU_VCH_GRANT::decodeMBT(const data::DataHeader& dataHeader, const data::DataBlock* blocks)
{
    assert(blocks != nullptr);

    /* stub */

    return true;
}

/* Encode a alternate trunking signalling block. */

void MBT_OSP_UU_VCH_GRANT::encodeMBT(data::DataHeader& dataHeader, uint8_t* pduUserData)
{
    assert(pduUserData != nullptr);

    dataHeader.setBlocksToFollow(2U);

    // either SU is named by this site's system and its address here unless another full identity was given
    const uint32_t srcNetId = (m_srcIdentity) ? m_srcNetId : s_siteData.netId();
    const uint32_t srcSysId = (m_srcIdentity) ? m_srcSysId : s_siteData.sysId();
    const uint32_t srcUnitId = (m_srcIdentity) ? m_srcUnitId : m_srcId;
    const uint32_t dstNetId = (m_dstIdentity) ? m_dstNetId : s_siteData.netId();
    const uint32_t dstSysId = (m_dstIdentity) ? m_dstSysId : s_siteData.sysId();
    const uint32_t dstUnitId = (m_dstIdentity) ? m_dstUnitId : m_dstId;

    uint8_t serviceOptions =
        (m_emergency ? 0x80U : 0x00U) +                                             // Emergency Flag
        (m_encrypted ? 0x40U : 0x00U) +                                             // Encrypted Flag
        (m_priority & 0x07U);                                                       // Priority

    dataHeader.setAMBTField8(serviceOptions);
    dataHeader.setAMBTField9((dstNetId >> 12) & 0xFFU);                             // Target Network ID (b19-12)

    uint16_t txFrequency = 0U;
    if ((m_grpVchId != 0U) || m_forceChannelId) {
        txFrequency = (txFrequency << 4) + m_grpVchId;                              // Tx Channel ID
    }
    else {
        txFrequency = (txFrequency << 4) + s_siteData.channelId();                  // Tx Channel ID
    }
    txFrequency = (txFrequency << 12) + m_grpVchNo;                                 // Tx Channel Number


    uint16_t rxFrequency = 0U;
    if ((m_rxGrpVchId != 0U) || m_forceChannelId) {
        rxFrequency = (rxFrequency << 4) + m_rxGrpVchId;                            // Rx Channel ID
    }
    else {
        rxFrequency = (rxFrequency << 4) + s_siteData.channelId();                  // Rx Channel ID
    }
    rxFrequency = (rxFrequency << 12) + m_rxGrpVchNo;                               // Rx Channel Number

    /** Block 1 */
    pduUserData[0U] = ((srcNetId >> 12) & 0xFFU);                                   // Source Network ID (b19-12)
    pduUserData[1U] = ((srcNetId >> 4) & 0xFFU);                                    // Source Network ID (b11-b4)
    pduUserData[2U] = ((srcNetId & 0x0FU) << 4) +                                   // Source Network ID (b3-b0)
        ((srcSysId >> 8) & 0x0FU);                                                  // Source System ID (b11-b8)
    pduUserData[3U] = (srcSysId & 0xFFU);                                           // Source System ID (b7-b0)
    SET_UINT24(srcUnitId, pduUserData, 4U);                                         // Source ID
    SET_UINT24(m_dstId, pduUserData, 7U);                                           // Target Radio Address
    SET_UINT16(txFrequency, pduUserData, 10U);                                      // Transmit Frequency

    /** Block 2 */
    SET_UINT16(rxFrequency, pduUserData, 12U);                                      // Receive Frequency
    pduUserData[14U] = ((dstNetId >> 4) & 0xFFU);                                   // Target Network ID (b11-b4)
    pduUserData[15U] = ((dstNetId & 0x0FU) << 4) +                                  // Target Network ID (b3-b0)
        ((dstSysId >> 8) & 0x0FU);                                                  // Target System ID (b11-b8)
    pduUserData[16U] = (dstSysId & 0xFFU);                                          // Target System ID (b7-b0)
    SET_UINT24(dstUnitId, pduUserData, 17U);                                        // Target ID

    AMBT::encode(dataHeader, pduUserData);
}

/* Returns a string that represents the current TSBK. */

std::string MBT_OSP_UU_VCH_GRANT::toString(bool isp)
{
    return std::string("TSBKO, IOSP_UU_VCH (Unit-to-Unit Voice Channel Grant - Explicit)");
}

/* Names the source SU by a full identity other than this site's system and Source Address. */

void MBT_OSP_UU_VCH_GRANT::setSrcIdentity(uint32_t netId, uint32_t sysId, uint32_t unitId)
{
    m_srcIdentity = true;
    m_srcNetId = netId & 0xFFFFFU;
    m_srcSysId = sysId & 0xFFFU;
    m_srcUnitId = unitId & 0xFFFFFFU;
}

/* Names the target SU by a full identity other than this site's system and Target Address. */

void MBT_OSP_UU_VCH_GRANT::setDstIdentity(uint32_t netId, uint32_t sysId, uint32_t unitId)
{
    m_dstIdentity = true;
    m_dstNetId = netId & 0xFFFFFU;
    m_dstSysId = sysId & 0xFFFU;
    m_dstUnitId = unitId & 0xFFFFFFU;
}
