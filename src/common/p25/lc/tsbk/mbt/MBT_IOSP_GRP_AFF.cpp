// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2022,2024 Bryan Biedenkapp, N2PLL
 *
 */
#include "Defines.h"
#include "p25/lc/tsbk/mbt/MBT_IOSP_GRP_AFF.h"
#include "Log.h"
#include "Utils.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::lc;
using namespace p25::lc::tsbk;

#include <cassert>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the MBT_IOSP_GRP_AFF class. */

MBT_IOSP_GRP_AFF::MBT_IOSP_GRP_AFF() : AMBT(),
    m_announceGroup(WUID_ALL),
    m_groupId(0U)
{
    m_lco = TSBKO::IOSP_GRP_AFF;

    // a response names this site's system as the group's home unless the caller names another
    m_netId = s_siteData.netId();
    m_sysId = s_siteData.sysId();
}

/* Decode a alternate trunking signalling block. */

bool MBT_IOSP_GRP_AFF::decodeMBT(const data::DataHeader& dataHeader, const data::DataBlock* blocks)
{
    assert(blocks != nullptr);

    DECLARE_UINT8_ARRAY(pduUserData, P25_PDU_UNCONFIRMED_LENGTH_BYTES * dataHeader.getBlocksToFollow());

    bool ret = AMBT::decode(dataHeader, blocks, pduUserData);
    if (!ret)
        return false;

    ulong64_t tsbkValue = AMBT::toValue(dataHeader, pduUserData);

    if (m_mfId == P25DEF::MFG_MOT) {
        m_sysId = (uint32_t)((dataHeader.getAMBTField8() & 0x0FU) << 8) |
            ((dataHeader.getAMBTField9() & 0xFFU) << 0);                            // System ID
        m_dstId = (uint32_t)((tsbkValue >> 24) & 0xFFFFU);                          // Talkgroup Address
    } else {
        m_netId = (uint32_t)((tsbkValue >> 44) & 0xFFFFFU);                         // Network ID
        m_sysId = (uint32_t)((tsbkValue >> 32) & 0xFFFU);                           // System ID
        m_dstId = (uint32_t)((tsbkValue >> 16) & 0xFFFFU);                          // Talkgroup Address
    }
    m_groupId = m_dstId;                                                            // Group ID
    m_srcId = dataHeader.getLLId();                                                 // Source Radio Address

    return true;
}

/* Encode a alternate trunking signalling block. */

void MBT_IOSP_GRP_AFF::encodeMBT(data::DataHeader& dataHeader, uint8_t* pduUserData)
{
    assert(pduUserData != nullptr);

    dataHeader.setBlocksToFollow(2U);

    dataHeader.setAMBTField8((m_netId >> 12) & 0xFFU);                              // (Group) Network ID (b19-12)
    dataHeader.setAMBTField9((m_netId >> 4) & 0xFFU);                               // (Group) Network ID (b11-b4)

    const uint32_t groupId = (m_groupId != 0U) ? m_groupId : m_dstId;

    /** Block 1 */
    pduUserData[0U] = ((m_netId & 0x0FU) << 4) +                                    // (Group) Network ID (b3-b0)
        ((m_sysId >> 8) & 0x0FU);                                                   // (Group) System ID (b11-b8)
    pduUserData[1U] = (m_sysId & 0xFFU);                                            // (Group) System ID (b7-b0)

    SET_UINT16(groupId, pduUserData, 2U);                                           // Group ID
    SET_UINT16(m_announceGroup, pduUserData, 4U);                                   // Announcement Group
    SET_UINT16(m_dstId, pduUserData, 6U);                                           // Group Address

    pduUserData[8U] = 0x80U +                                                       // Local/Global Affiliation Flag (0 = Local, 1 = Global)
        (m_response & 0x03U);                                                       // Affiliation Response
    ::memset(pduUserData + 9U, 0x00U, 3U);

    /** Block 2 */
    ::memset(pduUserData + 12U, 0x00U, 8U);

    AMBT::encode(dataHeader, pduUserData);
}

/* Sets the home system of the group named by a response. */

void MBT_IOSP_GRP_AFF::setGroupSystem(uint32_t netId, uint32_t sysId)
{
    m_netId = netId & 0xFFFFFU;
    m_sysId = sysId & 0xFFFU;
}

/* Returns a string that represents the current TSBK. */

std::string MBT_IOSP_GRP_AFF::toString(bool isp)
{
    return (isp) ? std::string("TSBKO, IOSP_GRP_AFF (Group Affiliation Request)") :
        std::string("TSBKO, IOSP_GRP_AFF (Group Affiliation Response)");
}
