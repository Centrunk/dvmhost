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
#include "p25/lc/tsbk/mbt/MBT_IOSP_UU_ANS.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::lc;
using namespace p25::lc::tsbk;

#include <cassert>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the MBT_IOSP_UU_ANS class. */

MBT_IOSP_UU_ANS::MBT_IOSP_UU_ANS() : AMBT()
{
    m_lco = TSBKO::IOSP_UU_ANS;

    // a request names this site's system as the calling unit's home unless the caller names another
    m_netId = s_siteData.netId();
    m_sysId = s_siteData.sysId();
}

/* Decode a alternate trunking signalling block. */

bool MBT_IOSP_UU_ANS::decodeMBT(const data::DataHeader& dataHeader, const data::DataBlock* blocks)
{
    assert(blocks != nullptr);

    DECLARE_UINT8_ARRAY(pduUserData, P25_PDU_UNCONFIRMED_LENGTH_BYTES * dataHeader.getBlocksToFollow());

    bool ret = AMBT::decode(dataHeader, blocks, pduUserData);
    if (!ret)
        return false;

    // TIA-102.AABC-D 4.1.3.2: in the answer response "Target" is the calling unit and "Source" is
    // the called unit. Header octet 8 carries the service options and octet 9 the answer response;
    // data block octet 0 is reserved, octets 1 - 4 carry the calling unit's WACN ID and System ID
    // and octets 5 - 7 its Unit ID
    const uint8_t serviceOptions = dataHeader.getAMBTField8();
    m_emergency = (serviceOptions & 0x80U) == 0x80U;                                // Emergency Flag
    m_encrypted = (serviceOptions & 0x40U) == 0x40U;                                // Encryption Flag
    m_priority = (serviceOptions & 0x07U);                                          // Priority
    m_response = dataHeader.getAMBTField9();                                        // Answer Response

    const uint32_t identity = GET_UINT32(pduUserData, 1U);
    m_netId = (identity >> 12) & 0xFFFFFU;                                          // Target (Calling) Network ID
    m_sysId = identity & 0xFFFU;                                                    // Target (Calling) System ID
    m_dstId = GET_UINT24(pduUserData, 5U);                                          // Target (Calling) ID
    m_srcId = dataHeader.getLLId();                                                 // Source (Called) Radio Address

    return true;
}

/* Encode a alternate trunking signalling block. */

void MBT_IOSP_UU_ANS::encodeMBT(data::DataHeader& dataHeader, uint8_t* pduUserData)
{
    assert(pduUserData != nullptr);

    dataHeader.setBlocksToFollow(1U);

    uint8_t serviceOptions =
        (m_emergency ? 0x80U : 0x00U) +                                             // Emergency Flag
        (m_encrypted ? 0x40U : 0x00U) +                                             // Encrypted Flag
        (m_priority & 0x07U);                                                       // Priority

    dataHeader.setAMBTField8(serviceOptions);
    dataHeader.setAMBTField9(0x00U);                                                // Reserved

    /** Block 1 */
    pduUserData[0U] = 0x00U;                                                        // Reserved
    pduUserData[1U] = ((m_netId >> 12) & 0xFFU);                                    // Source Network ID (b19-b12)
    pduUserData[2U] = ((m_netId >> 4) & 0xFFU);                                     // Source Network ID (b11-b4)
    pduUserData[3U] = ((m_netId & 0x0FU) << 4) +                                    // Source Network ID (b3-b0)
        ((m_sysId >> 8) & 0x0FU);                                                   // Source System ID (b11-b8)
    pduUserData[4U] = (m_sysId & 0xFFU);                                            // Source System ID (b7-b0)
    SET_UINT24(m_srcId, pduUserData, 5U);                                           // Source ID

    AMBT::encode(dataHeader, pduUserData);

    // TIA-102.AABC-D 4.2.4.2: the header of the answer request carries the Target Address (the
    // called unit), not the source; AMBT::encode() always places the source ID there
    dataHeader.setLLId(m_dstId);                                                    // Target Radio Address
}

/* Sets the full home identity of the calling unit named by an answer request. */

void MBT_IOSP_UU_ANS::setSourceIdentity(uint32_t netId, uint32_t sysId, uint32_t unitId)
{
    m_netId = netId & 0xFFFFFU;
    m_sysId = sysId & 0xFFFU;
    m_srcId = unitId & 0xFFFFFFU;
}

/* Returns a string that represents the current AMBT. */

std::string MBT_IOSP_UU_ANS::toString(bool isp)
{
    return (isp) ? std::string("TSBKO, IOSP_UU_ANS (Unit-to-Unit Answer Response - Extended)") :
        std::string("TSBKO, IOSP_UU_ANS (Unit-to-Unit Answer Request - Extended)");
}
