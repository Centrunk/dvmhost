// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @file P25RoamingNaming.h
 * @ingroup network_core
 * @file P25RoamingNaming.cpp
 * @ingroup network_core
 */
#if !defined(__P25_ROAMING_NAMING_H__)
#define __P25_ROAMING_NAMING_H__

#include "common/Defines.h"

#include <cstdint>
#include <functional>
#include <string>

// ---------------------------------------------------------------------------
//  Class Prototypes
// ---------------------------------------------------------------------------

namespace p25
{
    namespace lc
    {
        class DVM_COMMON_API TSBK;
    } // namespace lc
} // namespace p25

namespace network
{
    namespace roaming
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Names the parties of a P25 network message for display. A party named by its home identity
         *  (NET_CTRL_SRC_SUID / NET_CTRL_DST_SUID) is a unit or group of another system: it is shown by its full
         *  identity and its number is never looked up in this system's radio ID or talkgroup tables.
         * @ingroup network_core
         */
        class DVM_COMMON_API P25RoamingNaming {
        public:
            /**
             * @brief Function resolving an ID of this system to its alias.
             */
            typedef std::function<std::string(uint32_t)> Resolver;

            /**
             * @brief Formats a SUID in the notation of the log lines, $WACN.$SYS.$UNIT in hexadecimal.
             * @param netId WACN ID.
             * @param sysId System ID.
             * @param unitId Unit ID.
             * @returns std::string Formatted SUID, for example "$DEE00.$911.$00235B".
             */
            static std::string suid(uint32_t netId, uint32_t sysId, uint32_t unitId);
            /**
             * @brief Formats a SGID in the notation of the log lines, $WACN.$SYS.$GROUP in hexadecimal.
             * @param netId WACN ID.
             * @param sysId System ID.
             * @param groupId Group ID.
             * @returns std::string Formatted SGID, for example "$DEE00.$911.$01F4".
             */
            static std::string sgid(uint32_t netId, uint32_t sysId, uint32_t groupId);

            /**
             * @brief Determines if a trunking block addresses a unit as its destination (what a destination named by
             *  home identity is in a TSDU).
             * @param[in] tsbk Instance of p25::lc::TSBK (may be nullptr).
             * @returns bool True, if the block is a standard unit-addressed block, otherwise false.
             */
            static bool isUnitAddressedTSBK(const p25::lc::TSBK* tsbk);

            /**
             * @brief Gives the display name of the source of a P25 network message.
             * @param[in] header P25 network message header (at least 24 octets).
             * @param resolveLocal Resolves a unit of this system (used only for a source not named by home identity).
             * @returns std::string The source's SUID when it is named by home identity, otherwise its local alias.
             */
            static std::string sourceName(const uint8_t* header, const Resolver& resolveLocal);
            /**
             * @brief Gives the display name of the destination of a P25 network message.
             * @param[in] header P25 network message header (at least 24 octets).
             * @param unitDst Flag indicating the destination is a unit (unit-to-unit voice, or a unit-addressed TSDU)
             *  rather than a group.
             * @param resolveLocal Resolves an ID of this system (used only for a destination not named by home
             *  identity).
             * @returns std::string The destination's SUID (unit) or SGID (group) when it is named by home identity,
             *  otherwise its local alias.
             */
            static std::string destinationName(const uint8_t* header, bool unitDst, const Resolver& resolveLocal);
            /**
             * @brief Gives the display name of a unit reported with its home WACN ID and System ID (for example an
             *  FNE REST affiliation entry).
             * @param unitId Unit ID.
             * @param netId Unit's home WACN ID (0 when not reported).
             * @param sysId Unit's home System ID (0 when not reported).
             * @param ownNetId This system's WACN ID (0 when not known).
             * @param ownSysId This system's System ID (0 when not known).
             * @param resolveLocal Resolves a unit of this system.
             * @returns std::string The unit's SUID when its home is known to be another system, otherwise its local
             *  alias.
             */
            static std::string unitName(uint32_t unitId, uint32_t netId, uint32_t sysId, uint32_t ownNetId, uint32_t ownSysId,
                const Resolver& resolveLocal);
        };
    } // namespace roaming
} // namespace network

#endif // __P25_ROAMING_NAMING_H__
