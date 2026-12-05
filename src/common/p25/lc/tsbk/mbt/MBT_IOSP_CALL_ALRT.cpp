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
#include "p25/lc/tsbk/mbt/MBT_IOSP_CALL_ALRT.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::lc;
using namespace p25::lc::tsbk;

#include <cassert>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the MBT_IOSP_CALL_ALRT class. */

MBT_IOSP_CALL_ALRT::MBT_IOSP_CALL_ALRT() : AMBT(),
    m_srcIdentity(false),
    m_srcNetId(0U),
    m_srcSysId(0U),
    m_srcUnitId(0U),
    m_dstIdentity(false),
    m_dstNetId(0U),
    m_dstSysId(0U),
    m_dstUnitId(0U)
{
    m_lco = TSBKO::IOSP_CALL_ALRT;
}

/* Decode a alternate trunking signalling block. */

bool MBT_IOSP_CALL_ALRT::decodeMBT(const data::DataHeader& dataHeader, const data::DataBlock* blocks)
{
    assert(blocks != nullptr);

    DECLARE_UINT8_ARRAY(pduUserData, P25_PDU_UNCONFIRMED_LENGTH_BYTES * dataHeader.getBlocksToFollow());

    bool ret = AMBT::decode(dataHeader, blocks, pduUserData);
    if (!ret)
        return false;

    ulong64_t tsbkValue = AMBT::toValue(dataHeader, pduUserData);

    m_netId = (uint32_t)((tsbkValue >> 44) & 0xFFFFFU);                             // Network ID
    m_sysId = (uint32_t)((tsbkValue >> 32) & 0xFFFU);                               // System ID
    m_dstId = (uint32_t)((tsbkValue >> 8) & 0xFFFFFFU);                             // Target Radio Address
    m_srcId = dataHeader.getLLId();                                                 // Source Radio Address

    return true;
}

/* Encode a alternate trunking signalling block. */

void MBT_IOSP_CALL_ALRT::encodeMBT(data::DataHeader& dataHeader, uint8_t* pduUserData)
{
    assert(pduUserData != nullptr);

    // TIA-102.AABC-E 6.2.4.2: first data block octets 5 - 9 are reserved
    encodeExtendedIdentities(dataHeader, pduUserData,
        (m_srcIdentity) ? m_srcNetId : s_siteData.netId(), (m_srcIdentity) ? m_srcSysId : s_siteData.sysId(),
        (m_srcIdentity) ? m_srcUnitId : m_srcId, m_srcId,
        (m_dstIdentity) ? m_dstNetId : s_siteData.netId(), (m_dstIdentity) ? m_dstSysId : s_siteData.sysId(),
        (m_dstIdentity) ? m_dstUnitId : m_dstId);

    AMBT::encode(dataHeader, pduUserData);

    // the header carries the Target Address; AMBT::encode() always places the source ID there
    dataHeader.setLLId(m_dstId);                                                    // Target Radio Address
}

/* Returns a string that represents the current TSBK. */

std::string MBT_IOSP_CALL_ALRT::toString(bool isp)
{
    return (isp) ? std::string("TSBKO, IOSP_CALL_ALRT (Call Alert Request)") :
        std::string("TSBKO, IOSP_CALL_ALRT (Call Alert)");
}

/* Names the source SU by a full identity other than this site's system and Source Address. */

void MBT_IOSP_CALL_ALRT::setSrcIdentity(uint32_t netId, uint32_t sysId, uint32_t unitId)
{
    m_srcIdentity = true;
    m_srcNetId = netId & 0xFFFFFU;
    m_srcSysId = sysId & 0xFFFU;
    m_srcUnitId = unitId & 0xFFFFFFU;
}

/* Names the target SU by a full identity other than this site's system and Target Address. */

void MBT_IOSP_CALL_ALRT::setDstIdentity(uint32_t netId, uint32_t sysId, uint32_t unitId)
{
    m_dstIdentity = true;
    m_dstNetId = netId & 0xFFFFFU;
    m_dstSysId = sysId & 0xFFFU;
    m_dstUnitId = unitId & 0xFFFFFFU;
}
