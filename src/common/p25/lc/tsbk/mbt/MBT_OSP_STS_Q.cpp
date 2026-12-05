// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "Defines.h"
#include "p25/lc/tsbk/mbt/MBT_OSP_STS_Q.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::lc;
using namespace p25::lc::tsbk;

#include <cassert>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the MBT_OSP_STS_Q class. */

MBT_OSP_STS_Q::MBT_OSP_STS_Q() : AMBT(),
    m_srcIdentity(false),
    m_srcNetId(0U),
    m_srcSysId(0U),
    m_srcUnitId(0U),
    m_dstIdentity(false),
    m_dstNetId(0U),
    m_dstSysId(0U),
    m_dstUnitId(0U)
{
    m_lco = TSBKO::OSP_STS_Q;
}

/* Decode a alternate trunking signalling block. */

bool MBT_OSP_STS_Q::decodeMBT(const data::DataHeader& dataHeader, const data::DataBlock* blocks)
{
    assert(blocks != nullptr);

    // outbound-only message
    return false;
}

/* Encode a alternate trunking signalling block. */

void MBT_OSP_STS_Q::encodeMBT(data::DataHeader& dataHeader, uint8_t* pduUserData)
{
    assert(pduUserData != nullptr);

    // TIA-102.AABC-E 6.2.17.2: first data block octets 5 - 9 are reserved
    encodeExtendedIdentities(dataHeader, pduUserData,
        (m_srcIdentity) ? m_srcNetId : s_siteData.netId(), (m_srcIdentity) ? m_srcSysId : s_siteData.sysId(),
        (m_srcIdentity) ? m_srcUnitId : m_srcId, m_srcId,
        (m_dstIdentity) ? m_dstNetId : s_siteData.netId(), (m_dstIdentity) ? m_dstSysId : s_siteData.sysId(),
        (m_dstIdentity) ? m_dstUnitId : m_dstId);

    AMBT::encode(dataHeader, pduUserData);

    // the header carries the Target Address; AMBT::encode() always places the source ID there
    dataHeader.setLLId(m_dstId);                                                    // Target Radio Address
}

/* Returns a string that represents the current AMBT. */

std::string MBT_OSP_STS_Q::toString(bool isp)
{
    return std::string("TSBKO, OSP_STS_Q (Status Query - Extended)");
}

/* Names the source SU by a full identity other than this site's system and Source Address. */

void MBT_OSP_STS_Q::setSrcIdentity(uint32_t netId, uint32_t sysId, uint32_t unitId)
{
    m_srcIdentity = true;
    m_srcNetId = netId & 0xFFFFFU;
    m_srcSysId = sysId & 0xFFFU;
    m_srcUnitId = unitId & 0xFFFFFFU;
}

/* Names the target SU by a full identity other than this site's system and Target Address. */

void MBT_OSP_STS_Q::setDstIdentity(uint32_t netId, uint32_t sysId, uint32_t unitId)
{
    m_dstIdentity = true;
    m_dstNetId = netId & 0xFFFFFU;
    m_dstSysId = sysId & 0xFFFU;
    m_dstUnitId = unitId & 0xFFFFFFU;
}
