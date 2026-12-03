// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Modem Host Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "Defines.h"
#include "p25/lc/tsbk/ISP_UU_ANS_RSP.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::lc;
using namespace p25::lc::tsbk;

#include <cassert>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the ISP_UU_ANS_RSP class. */

ISP_UU_ANS_RSP::ISP_UU_ANS_RSP() : IOSP_UU_ANS()
{
    /* stub */
}

/* Encode a trunking signalling block. */

void ISP_UU_ANS_RSP::encode(uint8_t* data, bool rawTSBK, bool noTrellis)
{
    assert(data != nullptr);

    ulong64_t tsbkValue = 0U;

    tsbkValue =
        (m_emergency ? 0x80U : 0x00U) +                                             // Emergency Flag
        (m_encrypted ? 0x40U : 0x00U) +                                             // Encrypted Flag
        (m_priority & 0x07U);                                                       // Priority
    tsbkValue = (tsbkValue << 8) + m_response;                                      // Answer Response
    tsbkValue = (tsbkValue << 24) + (m_dstId & 0xFFFFFFU);                          // Target (Calling) Address
    tsbkValue = (tsbkValue << 24) + (m_srcId & 0xFFFFFFU);                          // Source (Answering) Address

    std::unique_ptr<uint8_t[]> tsbk = TSBK::fromValue(tsbkValue);
    TSBK::encode(data, tsbk.get(), rawTSBK, noTrellis);
}

/* Returns a string that represents the current TSBK. */

std::string ISP_UU_ANS_RSP::toString(bool isp)
{
    return std::string("TSBKI, IOSP_UU_ANS (Unit-to-Unit Answer Response)");
}
