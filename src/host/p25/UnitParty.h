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
 * @file UnitParty.h
 * @ingroup host_p25
 */
#if !defined(__P25_UNIT_PARTY_H__)
#define __P25_UNIT_PARTY_H__

#include "Defines.h"
#include "common/network/roaming/P25Roaming.h"

namespace p25
{
    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One party of a unit-addressed service as this site and the network know it.
     * @ingroup host_p25
     */
    struct UnitParty {
        uint32_t address = 0U;                  //!< Address of the SU on air at this site: its own Unit ID, its WUID, or 0 when it has none here.
        bool wuid = false;                      //!< Flag indicating the address is the WUID of a roaming SU registered here.
        bool foreign = false;                   //!< Flag indicating the SU's home system is not this system, so the network names it by its home identity.
        network::roaming::SUID suid;            //!< Home identity of the SU; this system and the Unit ID for an own unit.

        /**
         * @brief Tests whether the SU is an own unit named by its own Unit ID: neither a roaming SU registered here
         *  nor a unit of another system. Only such a unit is listed in this site's RID ACL and named on the network
         *  by its address.
         * @returns bool True if the party is an own unit named by its address; otherwise, false.
         */
        bool isPlain() const { return !foreign && !wuid; }
        /**
         * @brief Tests whether both parties of a unit-addressed service are own units named by their addresses, which
         *  keep the unit-to-unit path that existed before roaming.
         * @param first First party.
         * @param second Second party.
         * @returns bool True if both parties are own units named by their addresses; otherwise, false.
         */
        static bool isPlainPair(const UnitParty& first, const UnitParty& second) { return first.isPlain() && second.isPlain(); }
    };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Names the two parties of a unit-addressed service in a network message.
     * @ingroup host_p25
     */
    struct UnitNaming {
        uint32_t srcId = 0U;                    //!< Source as the network names it (its home Unit ID when flagged).
        uint32_t dstId = 0U;                    //!< Destination as the network names it (its home Unit ID when flagged).
        uint32_t netId = 0U;                    //!< WACN ID of the home system of the flagged parties; 0 when neither is flagged.
        uint32_t sysId = 0U;                    //!< System ID of the home system of the flagged parties; 0 when neither is flagged.
        uint8_t controlFlags = 0U;              //!< NET_CTRL_SRC_SUID and NET_CTRL_DST_SUID message header flags.
        bool dstForeign = false;                //!< Flag indicating the destination is a unit of another system, flagged or not.
        network::roaming::SUID talker;          //!< Talker of a third system named in the talker SUID field (source 0, unflagged); all zero otherwise.
    };
} // namespace p25

#endif // __P25_UNIT_PARTY_H__
