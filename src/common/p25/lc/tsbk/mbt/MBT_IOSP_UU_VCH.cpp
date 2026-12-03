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
#include "p25/lc/tsbk/mbt/MBT_IOSP_UU_VCH.h"
#include "Log.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::lc;
using namespace p25::lc::tsbk;

#include <cassert>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the MBT_IOSP_UU_VCH class. */

MBT_IOSP_UU_VCH::MBT_IOSP_UU_VCH() : AMBT()
{
    m_lco = TSBKO::IOSP_UU_VCH;
}

/* Decode a alternate trunking signalling block. */

bool MBT_IOSP_UU_VCH::decodeMBT(const data::DataHeader& dataHeader, const data::DataBlock* blocks)
{
    assert(blocks != nullptr);

    DECLARE_UINT8_ARRAY(pduUserData, P25_PDU_UNCONFIRMED_LENGTH_BYTES * dataHeader.getBlocksToFollow());

    bool ret = AMBT::decode(dataHeader, blocks, pduUserData);
    if (!ret)
        return false;

    // TIA-102.AABC-D 4.1.2.2: header octet 8 carries the service options and octet 9 is reserved;
    // data block octet 0 is reserved, octets 1 - 4 carry the target WACN ID and System ID and
    // octets 5 - 7 the target Unit ID
    const uint8_t serviceOptions = dataHeader.getAMBTField8();
    m_emergency = (serviceOptions & 0x80U) == 0x80U;                                // Emergency Flag
    m_encrypted = (serviceOptions & 0x40U) == 0x40U;                                // Encryption Flag
    m_priority = (serviceOptions & 0x07U);                                          // Priority

    const uint32_t identity = GET_UINT32(pduUserData, 1U);
    m_netId = (identity >> 12) & 0xFFFFFU;                                          // Target Network ID
    m_sysId = identity & 0xFFFU;                                                    // Target System ID
    m_dstId = GET_UINT24(pduUserData, 5U);                                          // Target ID
    m_srcId = dataHeader.getLLId();                                                 // Source Radio Address

    return true;
}

/* Encode a alternate trunking signalling block. */

void MBT_IOSP_UU_VCH::encodeMBT(data::DataHeader& dataHeader, uint8_t* pduUserData)
{
    assert(pduUserData != nullptr);

    LogError(LOG_P25, "MBT_IOSP_UU_VCH::encodeMBT(), bad call, the extended unit-to-unit grant is encoded by MBT_OSP_UU_VCH_GRANT");
}

/* Returns a string that represents the current AMBT. */

std::string MBT_IOSP_UU_VCH::toString(bool isp)
{
    return (isp) ? std::string("TSBKO, IOSP_UU_VCH (Unit-to-Unit Voice Channel Request - Extended)") :
        std::string("TSBKO, IOSP_UU_VCH (Unit-to-Unit Voice Channel Grant - Extended)");
}
