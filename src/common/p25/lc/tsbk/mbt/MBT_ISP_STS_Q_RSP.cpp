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
#include "p25/lc/tsbk/mbt/MBT_ISP_STS_Q_RSP.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::lc;
using namespace p25::lc::tsbk;

#include <cassert>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the MBT_ISP_STS_Q_RSP class. */

MBT_ISP_STS_Q_RSP::MBT_ISP_STS_Q_RSP() : AMBT(),
    m_statusValue(0U)
{
    m_lco = TSBKO::ISP_STS_Q_RSP;
}

/* Decode a alternate trunking signalling block. */

bool MBT_ISP_STS_Q_RSP::decodeMBT(const data::DataHeader& dataHeader, const data::DataBlock* blocks)
{
    assert(blocks != nullptr);

    DECLARE_UINT8_ARRAY(pduUserData, P25_PDU_UNCONFIRMED_LENGTH_BYTES * dataHeader.getBlocksToFollow());

    bool ret = AMBT::decode(dataHeader, blocks, pduUserData);
    if (!ret)
        return false;

    // TIA-102.AABC-E 6.1.14.2: header octets 8 - 9 carry the status; data block octets 0 - 3 the target's WACN ID
    //  and System ID and octets 4 - 6 its Target ID
    const uint32_t netIdField = GET_UINT24(pduUserData, 0U);
    const uint16_t sysIdField = GET_UINT16(pduUserData, 2U);

    m_statusValue = (uint16_t)((dataHeader.getAMBTField8() << 8) + dataHeader.getAMBTField9());    // Status Value
    m_netId = (netIdField >> 4) & 0xFFFFFU;                                         // Target Network ID
    m_sysId = sysIdField & 0xFFFU;                                                  // Target System ID
    m_dstId = GET_UINT24(pduUserData, 4U);                                          // Target ID
    m_srcId = dataHeader.getLLId();                                                 // Source Radio Address

    return true;
}

/* Encode a alternate trunking signalling block. */

void MBT_ISP_STS_Q_RSP::encodeMBT(data::DataHeader& dataHeader, uint8_t* pduUserData)
{
    assert(pduUserData != nullptr);

    // inbound-only message
    return;
}

/* Returns a string that represents the current AMBT. */

std::string MBT_ISP_STS_Q_RSP::toString(bool isp)
{
    return std::string("TSBKO, ISP_STS_Q_RSP (Status Query Response - Extended)");
}
