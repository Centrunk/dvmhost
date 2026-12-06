// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Modem Host Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @file P25WuidLookup.h
 * @ingroup host_lookups
 * @file P25WuidLookup.cpp
 * @ingroup host_lookups
 */
#if !defined(__P25_WUID_LOOKUP_H__)
#define __P25_WUID_LOOKUP_H__

#include "Defines.h"

#include <map>
#include <mutex>
#include <utility>
#include <vector>

namespace p25
{
    namespace lookups
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Implements the Working Unit ID (WUID) pool assigned to roaming subscriber units.
         *  Per TIA-102.AABD-B 6.2, a foreign SU (different WACN ID and/or System ID) is assigned a WUID
         *  from an operator-controlled pool that cannot be the Unit ID portion of a Home SUID.
         * @ingroup host_lookups
         */
        class HOST_SW_API P25WuidLookup {
        public:
            /**
             * @brief Subscriber Unit ID (SUID) of a registering subscriber unit.
             * @ingroup host_lookups
             */
            struct SUID {
                uint32_t netId;     //!< WACN ID (20-bit).
                uint32_t sysId;     //!< System ID (12-bit).
                uint32_t unitId;    //!< Unit ID (24-bit).
            };

            /**
             * @brief Initializes a new instance of the P25WuidLookup class.
             */
            P25WuidLookup();
            /**
             * @brief Copying is not permitted; the instance owns its mutex and WUID assignment state.
             * @param other Instance that would be copied.
             */
            P25WuidLookup(const P25WuidLookup& other) = delete;
            /**
             * @brief Copy assignment is not permitted; the instance owns its mutex and WUID assignment state.
             * @param other Instance that would be copied.
             * @returns P25WuidLookup& Not applicable; the operator is deleted.
             */
            P25WuidLookup& operator=(const P25WuidLookup& other) = delete;

            /**
             * @brief Validates a WUID pool range.
             * @param start First WUID of the pool (inclusive).
             * @param end Last WUID of the pool (inclusive).
             * @returns bool True if 0 < start <= end and end is below the reserved WUID range; otherwise, false.
             */
            static bool validRange(uint32_t start, uint32_t end);

            /**
             * @brief Configures the WUID pool and clears all assignments.
             * @param start First WUID of the pool (inclusive).
             * @param end Last WUID of the pool (inclusive).
             * @returns bool True if the pool was configured; false if the range is invalid (pool disabled).
             */
            bool setPool(uint32_t start, uint32_t end);
            /**
             * @brief Removes the pool and all assignments.
             */
            void clear();

            /**
             * @brief Gets the first WUID of the pool.
             * @returns uint32_t First WUID, or 0 if no pool is configured.
             */
            uint32_t poolStart() const;
            /**
             * @brief Gets the last WUID of the pool.
             * @returns uint32_t Last WUID, or 0 if no pool is configured.
             */
            uint32_t poolEnd() const;

            /**
             * @brief Allocates a WUID for a roaming SU.
             * @param suid SUID of the registering SU.
             * @returns uint32_t The SU's existing WUID, the lowest free pool WUID, or 0 if the pool is exhausted or disabled.
             */
            uint32_t allocate(const SUID& suid);
            /**
             * @brief Assigns a WUID chosen elsewhere (the system WUID the FNE assigned) to a roaming SU. An SU holding
             *  another WUID moves to the new one.
             * @param suid SUID of the registering SU.
             * @param wuid WUID to assign.
             * @param[out] previous WUID the SU held before when it moved; 0 otherwise.
             * @returns bool True if the SU holds the WUID; false if the WUID lies outside the pool or another SU holds it.
             */
            bool assign(const SUID& suid, uint32_t wuid, uint32_t& previous);
            /**
             * @brief Gets the WUID an SU would be assigned, without assigning it.
             * @param suid SUID to check.
             * @returns uint32_t The SU's existing WUID, the lowest free pool WUID, or 0 if the pool is exhausted or disabled.
             */
            uint32_t candidate(const SUID& suid) const;
            /**
             * @brief Releases an assigned WUID.
             * @param wuid WUID to release.
             * @returns bool True if an assignment was removed; otherwise, false.
             */
            bool release(uint32_t wuid);

            /**
             * @brief Finds the WUID assigned to an SUID.
             * @param suid SUID to look up.
             * @param[out] wuid Assigned WUID when found.
             * @returns bool True if the SUID has an assigned WUID; otherwise, false.
             */
            bool findBySuid(const SUID& suid, uint32_t& wuid) const;
            /**
             * @brief Finds the SUID assigned to a WUID.
             * @param wuid WUID to look up.
             * @param[out] suid Assigned SUID when found.
             * @returns bool True if the WUID is assigned; otherwise, false.
             */
            bool findByWuid(uint32_t wuid, SUID& suid) const;
            /**
             * @brief Determines whether a WUID can be assigned to a SUID, without assigning it.
             * @param suid SUID to check.
             * @returns bool True if the SUID already holds a WUID or the pool has a free WUID; otherwise, false.
             */
            bool canAllocate(const SUID& suid) const;

            /**
             * @brief Determines whether a WUID lies within the configured pool.
             * @param wuid WUID to test.
             * @returns bool True if a pool is configured and the WUID lies within it; otherwise, false.
             */
            bool isPoolWuid(uint32_t wuid) const;
            /**
             * @brief Records the roaming WUID range this site is configured with, whether or not roaming is in effect, so
             *  that an address in it is still known to be a roaming unit's. The pool, assignments and this range are
             *  independent: clear() and setPool() leave the range as it is.
             * @param start First WUID of the range (inclusive).
             * @param end Last WUID of the range (inclusive).
             * @returns bool True if the range was recorded; false if it is invalid (no range is kept).
             */
            bool setKnownRange(uint32_t start, uint32_t end);
            /**
             * @brief Determines whether a WUID lies within the roaming WUID range this site is configured with, whether or
             *  not roaming is in effect (setKnownRange()).
             * @param wuid WUID to test.
             * @returns bool True if a range is recorded and the WUID lies within it; otherwise, false.
             */
            bool isKnownRangeWuid(uint32_t wuid) const;
            /**
             * @brief Records the roaming WUID ranges of the system the FNE reported, replacing those reported before, so
             *  that an address in them is known to be a roaming unit's although this site did not assign it. The pool,
             *  assignments and the configured range are independent of these: clear(), setPool() and setKnownRange()
             *  leave them as they are.
             * @param ranges First and last WUID of each range (inclusive); a range that is not valid (validRange()) is not
             *  kept. Empty withdraws every range.
             * @param login Login to the FNE the ranges were received on (network::Network::getLoginCount()).
             */
            void setSystemRanges(const std::vector<std::pair<uint32_t, uint32_t>>& ranges, uint32_t login);
            /**
             * @brief Determines whether a WUID lies within a roaming WUID range the FNE reported on a login
             *  (setSystemRanges()).
             * @param wuid WUID to test.
             * @param login Current login to the FNE; ranges reported on any other login are not consulted.
             * @returns bool True if the ranges were reported on that login and one of them holds the WUID; otherwise, false.
             */
            bool isSystemRangeWuid(uint32_t wuid, uint32_t login) const;
            /**
             * @brief Gets the number of roaming WUID ranges the FNE reported (setSystemRanges()).
             * @returns uint32_t Number of ranges kept, whatever login they were reported on.
             */
            uint32_t systemRangeCount() const;
            /**
             * @brief Gets the number of assigned WUIDs.
             * @returns uint32_t Number of assigned WUIDs.
             */
            uint32_t count() const;

        private:
            mutable std::mutex m_mutex;
            uint32_t m_start;
            uint32_t m_end;
            uint32_t m_knownStart;
            uint32_t m_knownEnd;
            std::vector<std::pair<uint32_t, uint32_t>> m_systemRanges;  //!< Roaming WUID ranges the FNE reported (first, last).
            uint32_t m_systemRangesLogin;                               //!< Login to the FNE m_systemRanges were reported on.
            std::map<uint64_t, uint32_t> m_bySuid;
            std::map<uint32_t, SUID> m_byWuid;

            /**
             * @brief Packs an SUID into a 56-bit map key.
             * @param suid SUID to pack.
             * @returns uint64_t Packed key (WACN ID, System ID, Unit ID).
             */
            static uint64_t key(const SUID& suid);
            /**
             * @brief Finds the lowest pool WUID no SU holds (caller holds m_mutex).
             * @returns uint32_t Lowest free WUID, or 0 if the pool is exhausted or disabled.
             */
            uint32_t lowestFree() const;
        };
    } // namespace lookups
} // namespace p25

#endif // __P25_WUID_LOOKUP_H__
