// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/SIPTimers.h"

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPTimers class with the default T1, T2 and T4. */

SIPTimers::SIPTimers() :
    m_t1(ISSI_SIP_T1_MS),
    m_t2(ISSI_SIP_T2_MS),
    m_t4(ISSI_SIP_T4_MS)
{
    /* stub */
}

/* Sets the base timers. */

bool SIPTimers::set(uint32_t t1, uint32_t t2, uint32_t t4)
{
    if (t1 == 0U || t2 < t1 || t2 > ISSI_SIP_TIMER_MAX_MS)
        return false;
    if (t4 == 0U || t4 > ISSI_SIP_TIMER_MAX_MS)
        return false;

    m_t1 = t1;
    m_t2 = t2;
    m_t4 = t4;
    return true;
}

/* Gets the transaction timeout, 64*T1. */

uint32_t SIPTimers::transactionTimeout() const
{
    // T1 is at most ISSI_SIP_TIMER_MAX_MS, so the product cannot overflow
    return m_t1 * ISSI_SIP_TIMEOUT_T1_MULTIPLE;
}

/* Gets Timer D. */

uint32_t SIPTimers::timerD() const
{
    // The client cannot know the T1 its peer uses, so RFC 3261 sets an absolute floor of 32 seconds; a larger
    // agreed T1 lengthens the peer's Timer H, and Timer D follows it.
    uint32_t timeout = transactionTimeout();
    return (timeout > ISSI_SIP_TIMER_D_MIN_MS) ? timeout : ISSI_SIP_TIMER_D_MIN_MS;
}

/* Gets the retransmission interval that follows one that has just expired. */

uint32_t SIPTimers::nextInterval(uint32_t current, bool capAtT2) const
{
    uint32_t limit = capAtT2 ? m_t2 : transactionTimeout();
    if (current > limit / 2U)
        return limit;

    return current * 2U;
}
