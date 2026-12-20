// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
/**
 * @file SIPTimers.h
 * @ingroup p25_issi
 * @file SIPTimers.cpp
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__SIP_TIMERS_H__)
#define  __P25_ISSI__SIP_TIMERS_H__

#include "common/Defines.h"
#include "common/p25/issi/ISSIDefines.h"

namespace p25
{
    namespace issi
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Holds the base SIP transaction timers T1, T2 and T4 over UDP and derives the RFC 3261 17
         *  transaction timers from them. TIA-102.BACA-B 5.5 leaves T1 and T2 to agreement between operators,
         *  defaulting to Table 58. All values are in milliseconds.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPTimers {
        public:
            /**
             * @brief Initializes a new instance of the SIPTimers class with the default T1, T2 and T4.
             */
            SIPTimers();

            /**
             * @brief Sets the base timers.
             * @param t1 Round trip estimate T1, in milliseconds (1 to ISSI_SIP_TIMER_MAX_MS).
             * @param t2 Largest retransmission interval T2, in milliseconds (T1 to ISSI_SIP_TIMER_MAX_MS).
             * @param t4 Longest time a message stays in the network T4, in milliseconds (1 to
             *  ISSI_SIP_TIMER_MAX_MS).
             * @returns bool True, if every value is in range and was stored; otherwise false, and this instance is
             *  left unchanged.
             */
            bool set(uint32_t t1, uint32_t t2, uint32_t t4);

            /**
             * @brief Gets the transaction timeout, 64*T1: Timers B, F and H, and Timer J on UDP (RFC 3261 17).
             * @returns uint32_t Transaction timeout, in milliseconds.
             */
            uint32_t transactionTimeout() const;
            /**
             * @brief Gets Timer D, the time an INVITE client transaction absorbs retransmitted final responses:
             *  the transaction timeout, but never less than 32 seconds (RFC 3261 17.1.1.2).
             * @returns uint32_t Timer D, in milliseconds.
             */
            uint32_t timerD() const;
            /**
             * @brief Gets the retransmission interval that follows one that has just expired: double it, held at
             *  T2 when the timer is capped (Timers E and G) and never beyond the transaction timeout (Timer A,
             *  which is not capped, cannot outlast Timer B).
             * @param current Interval that has just expired, in milliseconds.
             * @param capAtT2 True for Timers E and G, false for Timer A.
             * @returns uint32_t Next interval, in milliseconds.
             */
            uint32_t nextInterval(uint32_t current, bool capAtT2) const;

        public:
            /**
             * @brief Round trip estimate T1, in milliseconds; the first retransmission interval.
             */
            DECLARE_RO_PROPERTY(uint32_t, t1, T1);
            /**
             * @brief Largest retransmission interval T2, in milliseconds, for non-INVITE requests and INVITE
             *  responses.
             */
            DECLARE_RO_PROPERTY(uint32_t, t2, T2);
            /**
             * @brief Longest time a message stays in the network T4, in milliseconds; Timers I and K on UDP.
             */
            DECLARE_RO_PROPERTY(uint32_t, t4, T4);
        };
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__SIP_TIMERS_H__
