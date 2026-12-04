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
#include "network/roaming/P25RoamingNaming.h"
#include "network/BaseNetwork.h"
#include "p25/P25Defines.h"
#include "p25/lc/TSBK.h"

using namespace network;
using namespace network::roaming;
using namespace p25::defines;

#include <cstdio>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Formats a SUID in the notation of the log lines. */

std::string P25RoamingNaming::suid(uint32_t netId, uint32_t sysId, uint32_t unitId)
{
    char text[24U];
    ::snprintf(text, sizeof(text), "$%05X.$%03X.$%06X", netId & 0xFFFFFU, sysId & 0xFFFU, unitId & 0xFFFFFFU);
    return std::string(text);
}

/* Formats a SGID in the notation of the log lines. */

std::string P25RoamingNaming::sgid(uint32_t netId, uint32_t sysId, uint32_t groupId)
{
    char text[24U];
    ::snprintf(text, sizeof(text), "$%05X.$%03X.$%04X", netId & 0xFFFFFU, sysId & 0xFFFU, groupId & 0xFFFFU);
    return std::string(text);
}

/* Determines if a trunking block addresses a unit as its destination. */

bool P25RoamingNaming::isUnitAddressedTSBK(const p25::lc::TSBK* tsbk)
{
    if (tsbk == nullptr || tsbk->getMFId() != MFG_STANDARD) {
        return false;
    }

    switch (tsbk->getLCO()) {
    case TSBKO::IOSP_UU_VCH:
    case TSBKO::IOSP_UU_ANS:
    case TSBKO::OSP_UU_VCH_GRANT_UPD:
    case TSBKO::IOSP_STS_UPDT:
    case TSBKO::IOSP_STS_Q:
    case TSBKO::IOSP_MSG_UPDT:
    case TSBKO::IOSP_RAD_MON:
    case TSBKO::IOSP_CALL_ALRT:
    case TSBKO::IOSP_ACK_RSP:
    case TSBKO::IOSP_EXT_FNCT:
        return true;
    default:
        return false;
    }
}

/* Gives the display name of the source of a P25 network message. */

std::string P25RoamingNaming::sourceName(const uint8_t* header, const Resolver& resolveLocal)
{
    const uint32_t srcId = GET_UINT24(header, 5U);
    if ((header[14U] & NET_CTRL_SRC_SUID) != NET_CTRL_SRC_SUID) {
        return resolveLocal(srcId);
    }

    // the header WACN ID (octets 16 - 18) and System ID (octets 11 - 12) are the source's home system
    const uint32_t netId = GET_UINT24(header, 16U);
    const uint32_t sysId = GET_UINT16(header, 11U);
    return suid(netId, sysId, srcId);
}

/* Gives the display name of the destination of a P25 network message. */

std::string P25RoamingNaming::destinationName(const uint8_t* header, bool unitDst, const Resolver& resolveLocal)
{
    const uint32_t dstId = GET_UINT24(header, 8U);
    if ((header[14U] & NET_CTRL_DST_SUID) != NET_CTRL_DST_SUID) {
        return resolveLocal(dstId);
    }

    // a unit destination or a group homed in another system, of the header's system; when both parties are flagged
    //  they are of the one system
    const uint32_t netId = GET_UINT24(header, 16U);
    const uint32_t sysId = GET_UINT16(header, 11U);
    return unitDst ? suid(netId, sysId, dstId) : sgid(netId, sysId, dstId);
}

/* Gives the display name of a unit reported with its home WACN ID and System ID. */

std::string P25RoamingNaming::unitName(uint32_t unitId, uint32_t netId, uint32_t sysId, uint32_t ownNetId, uint32_t ownSysId,
    const Resolver& resolveLocal)
{
    // without both identities the unit cannot be told apart from one of this system's
    const bool reported = netId != 0U && sysId != 0U;
    const bool ownKnown = ownNetId != 0U && ownSysId != 0U;
    if (!reported || !ownKnown || (netId == ownNetId && sysId == ownSysId)) {
        return resolveLocal(unitId);
    }

    return suid(netId, sysId, unitId);
}
