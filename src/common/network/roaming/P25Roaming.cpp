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
#include "network/roaming/P25Roaming.h"
#include "network/RTPFNEHeader.h"
#include "network/RawFrameQueue.h"

using namespace network;
using namespace network::roaming;

#include <algorithm>
#include <cmath>
#include <cstring>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Packs the SUID into its 64-bit table key. */

uint64_t SUID::pack() const
{
    return ((uint64_t)(netId & ROAM_MAX_WACN) << 36) | ((uint64_t)(sysId & ROAM_MAX_SYSID) << 24) |
        (uint64_t)(unitId & ROAM_MAX_UNIT_ID);
}

/* Unpacks a 64-bit SUID table key. */

SUID SUID::unpack(uint64_t key)
{
    SUID suid;
    suid.netId = (uint32_t)((key >> 36) & ROAM_MAX_WACN);
    suid.sysId = (uint32_t)((key >> 24) & ROAM_MAX_SYSID);
    suid.unitId = (uint32_t)(key & ROAM_MAX_UNIT_ID);
    return suid;
}

/* Checks the WACN ID, System ID and Unit ID ranges. */

bool SUID::valid() const
{
    return validSystem(netId, sysId) && unitId <= ROAM_MAX_UNIT_ID;
}

/* Compares two SUIDs. */

bool SUID::operator==(const SUID& other) const
{
    return netId == other.netId && sysId == other.sysId && unitId == other.unitId;
}

/* Checks the WACN ID and System ID ranges. */

bool SUID::validSystem(uint32_t netId, uint32_t sysId)
{
    return netId <= ROAM_MAX_WACN && sysId <= ROAM_MAX_SYSID;
}

/* Checks that a WACN ID and System ID are both assigned and within range. */

bool SUID::validIdentity(uint32_t netId, uint32_t sysId)
{
    return netId != 0U && sysId != 0U && validSystem(netId, sysId);
}

/* Packs a WACN ID and System ID into a 32-bit system table key. */

uint32_t SUID::systemKey(uint32_t netId, uint32_t sysId)
{
    return ((netId & ROAM_MAX_WACN) << 12) | (sysId & ROAM_MAX_SYSID);
}

/* Checks the WACN ID and System ID ranges. */

bool RfssIdentity::valid() const
{
    return SUID::validSystem(netId, sysId);
}

/* Compares two RFSS identities. */

bool RfssIdentity::operator==(const RfssIdentity& other) const
{
    return netId == other.netId && sysId == other.sysId && rfssId == other.rfssId;
}

/* Packs the SGID into its 48-bit table key. */

uint64_t SGID::pack() const
{
    return ((uint64_t)(netId & ROAM_MAX_WACN) << 28) | ((uint64_t)(sysId & ROAM_MAX_SYSID) << 16) |
        (uint64_t)(groupId & ROAM_MAX_GROUP_ID);
}

/* Unpacks a 48-bit SGID table key. */

SGID SGID::unpack(uint64_t key)
{
    SGID sgid;
    sgid.netId = (uint32_t)((key >> 28) & ROAM_MAX_WACN);
    sgid.sysId = (uint32_t)((key >> 16) & ROAM_MAX_SYSID);
    sgid.groupId = (uint32_t)(key & ROAM_MAX_GROUP_ID);
    return sgid;
}

/* Checks the WACN ID, System ID and Group ID ranges. */

bool SGID::valid() const
{
    return SUID::validSystem(netId, sysId) && groupId <= ROAM_MAX_GROUP_ID;
}

/* Compares two SGIDs. */

bool SGID::operator==(const SGID& other) const
{
    return netId == other.netId && sysId == other.sysId && groupId == other.groupId;
}

/* Checks the presence bits and the range of every present attribute. */

bool GroupServiceProfile::valid() const
{
    if ((present & ~ROAM_GSP_ALL) != 0U) {
        return false;
    }

    // the announcement group is a fully qualified SGID (BACA 3.8.1.2); Group ID 0 names no group
    if (has(ROAM_GSP_AGROUP) && (!SUID::validIdentity(announcementGroup.netId, announcementGroup.sysId) ||
        !announcementGroup.valid() || announcementGroup.groupId == 0U)) {
        return false;
    }

    if (has(ROAM_GSP_PRIORITY) && (priority < ROAM_GSP_MIN_PRIORITY || priority > ROAM_GSP_MAX_PRIORITY)) {
        return false;
    }

    if ((has(ROAM_GSP_ACCESS) && access > 1U) || (has(ROAM_GSP_ECAP) && emergencyCapable > 1U) ||
        (has(ROAM_GSP_EPREEMPT) && emergencyPreemption > 1U) || (has(ROAM_GSP_IC) && interconnect > 1U) ||
        (has(ROAM_GSP_ICSECSTART) && interconnectSecure > 1U)) {
        return false;
    }

    if ((has(ROAM_GSP_RFHANGT) && rfHangTime > ROAM_GSP_MAX_TIME) || (has(ROAM_GSP_CCSETUPT) && ccSetupTime > ROAM_GSP_MAX_TIME)) {
        return false;
    }

    if (has(ROAM_GSP_INTMODE) && interruptMode > ROAM_GSP_MAX_INTMODE) {
        return false;
    }

    if (has(ROAM_GSP_SEC) && (security < ROAM_GSP_SEC_CLEAR || security > ROAM_GSP_SEC_BOTH)) {
        return false;
    }

    return true;
}

/* Checks every attribute against its range. */

bool UnitProfile::valid() const
{
    return unitCall <= RoamUnitCall::BOTH && priority <= ROAM_MAX_UNIT_PRIORITY && availCheck >= RoamAvailCheck::AVAILABILITY_ONLY &&
        availCheck <= RoamAvailCheck::BOTH && prefSetup <= RoamPrefSetup::DIRECT && groupCall <= RoamGroupCall::BOTH;
}

/* Compares two profiles. */

bool UnitProfile::operator==(const UnitProfile& other) const
{
    return unitCall == other.unitCall && priority == other.priority && fullDuplex == other.fullDuplex && secure == other.secure &&
        availCheck == other.availCheck && prefSetup == other.prefSetup && groupCall == other.groupCall;
}

/* Gets the exact length of a ROAMING message. */

uint32_t P25Roaming::messageLength(uint8_t subFunc)
{
    switch (subFunc) {
    case NET_SUBFUNC::ROAM_GRP_SERVING_REG:
        return MSG_ROAM_GRP_SERVING_REG_LEN;
    case NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP:
        return MSG_ROAM_GRP_SERVING_REG_RSP_LEN;
    case NET_SUBFUNC::ROAM_GRP_SERVING_DEREG:
        return MSG_ROAM_GRP_SERVING_DEREG_LEN;
    case NET_SUBFUNC::ROAM_GRP_SERVING_DEREG_RSP:
    case NET_SUBFUNC::ROAM_GRP_HOME_DEREG_RSP:
    case NET_SUBFUNC::ROAM_GRP_QUERY_RSP:
        return MSG_ROAM_GRP_RSP_LEN;
    case NET_SUBFUNC::ROAM_GRP_HOME_DEREG:
        return MSG_ROAM_GRP_HOME_DEREG_LEN;
    case NET_SUBFUNC::ROAM_GRP_QUERY:
        return MSG_ROAM_GRP_QUERY_LEN;
    case NET_SUBFUNC::ROAM_SERVING_REG:
        return MSG_ROAM_SERVING_REG_LEN;
    case NET_SUBFUNC::ROAM_SERVING_REG_RSP:
        return MSG_ROAM_SERVING_REG_RSP_LEN;
    case NET_SUBFUNC::ROAM_SERVING_DEREG:
        return MSG_ROAM_SERVING_DEREG_LEN;
    case NET_SUBFUNC::ROAM_SERVING_DEREG_RSP:
        return MSG_ROAM_SERVING_DEREG_RSP_LEN;
    case NET_SUBFUNC::ROAM_HOME_DEREG:
        return MSG_ROAM_HOME_DEREG_LEN;
    case NET_SUBFUNC::ROAM_HOME_DEREG_RSP:
        return MSG_ROAM_HOME_DEREG_RSP_LEN;
    case NET_SUBFUNC::ROAM_QUERY:
        return MSG_ROAM_QUERY_LEN;
    case NET_SUBFUNC::ROAM_QUERY_RSP:
        return MSG_ROAM_QUERY_RSP_LEN;
    case NET_SUBFUNC::ROAM_GEN_RSP:
        return MSG_ROAM_GEN_RSP_LEN;
    case NET_SUBFUNC::ROAM_HOST_GRP_AFFIL:
    case NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL:
        return MSG_ROAM_HOST_GRP_REPORT_LEN;
    case NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP:
    case NET_SUBFUNC::ROAM_HOST_GRP_STATUS:
        return MSG_ROAM_HOST_GRP_STATUS_LEN;
    case NET_SUBFUNC::ROAM_HOST_WUID_QUERY:
        return MSG_ROAM_HOST_WUID_QUERY_LEN;
    case NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP:
        return MSG_ROAM_HOST_WUID_QUERY_RSP_LEN;
    default:
        return 0U;
    }
}

/* Classifies a ROAMING sub-function. */

bool P25Roaming::isRequest(uint8_t subFunc)
{
    return (subFunc & 0x01U) == 0x00U;
}

/* Classifies a ROAMING sub-function as group mobility. */

bool P25Roaming::isGroup(uint8_t subFunc)
{
    return subFunc >= NET_SUBFUNC::ROAM_GRP_SERVING_REG && subFunc <= NET_SUBFUNC::ROAM_GRP_QUERY_RSP;
}

/* Gets the request sub-function a general response rejects. */

bool P25Roaming::rejectedSubFunc(uint8_t subFunc, const uint8_t* data, uint32_t length, uint8_t& rejected)
{
    if (subFunc != NET_SUBFUNC::ROAM_GEN_RSP || data == nullptr || length != MSG_ROAM_GEN_RSP_LEN) {
        return false;
    }

    rejected = data[6U];
    return true;
}

/* Classifies a ROAMING sub-function as a site host's group mobility exchange with its own FNE. */

bool P25Roaming::isHostGroup(uint8_t subFunc)
{
    return subFunc >= NET_SUBFUNC::ROAM_HOST_GRP_AFFIL && subFunc <= NET_SUBFUNC::ROAM_HOST_GRP_STATUS;
}

/* Classifies a ROAMING sub-function as a site host's WUID binding exchange with its own FNE. */

bool P25Roaming::isHostWuid(uint8_t subFunc)
{
    return subFunc == NET_SUBFUNC::ROAM_HOST_WUID_QUERY || subFunc == NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP;
}

/* Classifies a ROAMING sub-function as an exchange between a home FNE and an ISSI gateway. */

bool P25Roaming::isIsgw(uint8_t subFunc)
{
    return subFunc == NET_SUBFUNC::ROAM_ISGW_ROLE || subFunc == NET_SUBFUNC::ROAM_ISGW_STATUS ||
        subFunc == NET_SUBFUNC::ROAM_ISGW_ENVELOPE;
}

/* Encodes a ROAMING message. */

uint32_t P25Roaming::encode(const RoamingMessage& msg, uint8_t* buffer, uint32_t bufferLen)
{
    // the unit service profile is carried only by a successful Serving Registration Response
    const bool withProfile = msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP && msg.hasUnitProfile;
    if (withProfile && (msg.result != RoamResult::SUCCESS || !msg.unitProfile.valid())) {
        return 0U;
    }

    // the system WUID is carried only by a Serving Registration and a successful Serving Registration Response
    const bool withWuid = msg.hasWuid && (msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG || msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP);
    if (msg.hasWuid && (!withWuid || msg.wuid > ROAM_MAX_WUID ||
        (msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP && msg.result != RoamResult::SUCCESS))) {
        return 0U;
    }

    uint32_t length = withProfile ? MSG_ROAM_SERVING_REG_RSP_PROFILE_LEN : messageLength(msg.subFunc);
    if (withWuid) {
        length += 3U;
    }

    if (buffer == nullptr || length == 0U || bufferLen < length || !knownVersion(msg.version)) {
        return 0U;
    }

    // a host report names the unit by its registration identity; a status carries a defined status and a valid profile
    if (isHostGroup(msg.subFunc)) {
        const bool report = isRequest(msg.subFunc);
        if (!msg.sgid.valid() || (report && !msg.suid.valid()) ||
            (!report && (msg.groupStatus > RoamGroupStatus::REJECTED || !msg.profile.valid()))) {
            return 0U;
        }

        ::memset(buffer, 0x00U, length);

        buffer[0U] = msg.version;                                                   // Version
        buffer[1U] = msg.hopCount;                                                  // Hop Count
        SET_UINT32(msg.txnId, buffer, 2U);                                          // Transaction ID
        writeSGID(msg.sgid, buffer, ROAM_HEADER_LEN);

        if (report) {
            writeSUID(msg.suid, buffer, 13U);
        }
        else {
            buffer[13U] = msg.groupStatus;                                          // Group Status
            writeProfile(msg.profile, buffer, 14U);
        }

        return length;
    }

    // a WUID binding query names an assignable WUID; only a successful answer names the bound unit, and with it the group
    //  homed in another system the unit is affiliated to, when there is one
    if (isHostWuid(msg.subFunc)) {
        const bool found = !isRequest(msg.subFunc) && msg.result == RoamResult::SUCCESS;
        const bool withGroup = found && msg.sgid.groupId != 0U;
        if (msg.wuid == 0U || msg.wuid > ROAM_MAX_WUID || (found && !validParty(msg.suid)) ||
            (withGroup && (!msg.sgid.valid() || !SUID::validIdentity(msg.sgid.netId, msg.sgid.sysId)))) {
            return 0U;
        }

        ::memset(buffer, 0x00U, length);

        buffer[0U] = msg.version;                                                   // Version
        buffer[1U] = msg.hopCount;                                                  // Hop Count
        SET_UINT32(msg.txnId, buffer, 2U);                                          // Transaction ID
        SET_UINT24(msg.wuid, buffer, ROAM_HEADER_LEN);                              // WUID

        if (!isRequest(msg.subFunc)) {
            buffer[9U] = msg.result;                                                // Result
            if (found) {
                writeSUID(msg.suid, buffer, 10U);
                if (withGroup) {
                    writeSGID(msg.sgid, buffer, 18U);
                }
            }
        }

        return length;
    }

    const bool group = isGroup(msg.subFunc);
    if (msg.subFunc != NET_SUBFUNC::ROAM_GEN_RSP && (group ? !msg.sgid.valid() : !msg.suid.valid())) {
        return 0U;
    }

    // every group request names a serving RFSS: the registering one, or the one a group home addresses
    const bool withServing = (msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG || msg.subFunc == NET_SUBFUNC::ROAM_SERVING_DEREG ||
        (group && isRequest(msg.subFunc)));
    if (withServing && !msg.serving.valid()) {
        return 0U;
    }

    if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP && !msg.profile.valid()) {
        return 0U;
    }

    // presence, the Home Deregistration qualifier, interested, and the Serving Registration Response access and flags
    //  are written only with a defined value, as the decoder accepts no other
    if ((msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG && msg.presence > RoamPresence::CONFIRMED) ||
        (msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP && (!validAccess(msg.access) || !validFlags(msg.flags))) ||
        ((msg.subFunc == NET_SUBFUNC::ROAM_HOME_DEREG || msg.subFunc == NET_SUBFUNC::ROAM_GRP_HOME_DEREG) &&
            msg.qualifier > RoamQualifier::NON_ROAMED) ||
        (msg.subFunc == NET_SUBFUNC::ROAM_QUERY_RSP && msg.interested > ROAM_INTERESTED)) {
        return 0U;
    }

    ::memset(buffer, 0x00U, length);

    buffer[0U] = msg.version;                                                       // Version
    buffer[1U] = msg.hopCount;                                                      // Hop Count
    SET_UINT32(msg.txnId, buffer, 2U);                                              // Transaction ID

    if (msg.subFunc == NET_SUBFUNC::ROAM_GEN_RSP) {
        buffer[6U] = msg.rejectedSubFunc;                                           // Rejected Sub-Function
        buffer[7U] = msg.result;                                                    // Result
        return length;
    }

    if (group) {
        writeSGID(msg.sgid, buffer, ROAM_HEADER_LEN);

        switch (msg.subFunc) {
        case NET_SUBFUNC::ROAM_GRP_SERVING_REG:
        case NET_SUBFUNC::ROAM_GRP_SERVING_DEREG:
            writeRfss(msg.serving, buffer, 13U);
            break;
        case NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP:
            buffer[13U] = msg.result;                                               // Result
            SET_UINT32(msg.expires, buffer, 14U);                                   // Expires (seconds)
            writeProfile(msg.profile, buffer, 18U);
            break;
        case NET_SUBFUNC::ROAM_GRP_HOME_DEREG:
            writeRfss(msg.serving, buffer, 13U);
            buffer[19U] = msg.qualifier;                                            // Qualifier
            break;
        case NET_SUBFUNC::ROAM_GRP_QUERY:
            writeRfss(msg.serving, buffer, 13U);
            buffer[19U] = msg.queryType;                                            // Query Type
            break;
        default:
            // GRP_SERVING_DEREG_RSP, GRP_HOME_DEREG_RSP and GRP_QUERY_RSP
            buffer[13U] = msg.result;                                               // Result
            break;
        }

        return length;
    }

    writeSUID(msg.suid, buffer, ROAM_HEADER_LEN);

    switch (msg.subFunc) {
    case NET_SUBFUNC::ROAM_SERVING_REG:
        writeRfss(msg.serving, buffer, 14U);
        buffer[20U] = msg.presence;                                                 // Presence
        if (withWuid) {
            SET_UINT24(msg.wuid, buffer, 21U);                                      // WUID held
        }
        break;
    case NET_SUBFUNC::ROAM_SERVING_REG_RSP:
        buffer[14U] = msg.result;                                                   // Result
        SET_UINT32(msg.expires, buffer, 15U);                                       // Expires (seconds)
        buffer[19U] = msg.access;                                                   // Access
        buffer[20U] = msg.flags;                                                    // Flags
        if (withProfile) {
            buffer[21U] = msg.unitProfile.unitCall;                                 // u-ucall
            buffer[22U] = msg.unitProfile.priority;                                 // u-upri
            buffer[23U] = msg.unitProfile.fullDuplex ? 1U : 0U;                     // u-dup
            buffer[24U] = msg.unitProfile.secure ? 1U : 0U;                         // u-sec
            buffer[25U] = msg.unitProfile.availCheck;                               // u-availcheck
            buffer[26U] = msg.unitProfile.prefSetup;                                // u-prefsetup
        }
        if (withWuid) {
            SET_UINT24(msg.wuid, buffer, length - 3U);                              // System WUID assigned
        }
        break;
    case NET_SUBFUNC::ROAM_SERVING_DEREG:
        writeRfss(msg.serving, buffer, 14U);
        break;
    case NET_SUBFUNC::ROAM_SERVING_DEREG_RSP:
    case NET_SUBFUNC::ROAM_HOME_DEREG_RSP:
        buffer[14U] = msg.result;                                                   // Result
        break;
    case NET_SUBFUNC::ROAM_HOME_DEREG:
        buffer[14U] = msg.qualifier;                                                // Qualifier
        break;
    case NET_SUBFUNC::ROAM_QUERY:
        buffer[14U] = msg.queryType;                                                // Query Type
        break;
    case NET_SUBFUNC::ROAM_QUERY_RSP:
        buffer[14U] = msg.result;                                                   // Result
        buffer[15U] = msg.interested;                                               // Interested
        break;
    default:
        break;
    }

    return length;
}

/* Decodes a ROAMING message. */

RoamDecode::E P25Roaming::decode(uint8_t subFunc, const uint8_t* data, uint32_t length, RoamingMessage& msg)
{
    const uint32_t expected = messageLength(subFunc);
    if (expected == 0U) {
        return RoamDecode::UNKNOWN_SUBFUNC;
    }

    // a Serving Registration Response may also come in its form carrying the unit service profile; a Serving
    //  Registration and its response between a site host and its own FNE may also carry the system WUID
    const bool rsp = subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP;
    const bool withProfile = rsp && (length == MSG_ROAM_SERVING_REG_RSP_PROFILE_LEN || length == MSG_ROAM_SERVING_REG_RSP_PROFILE_WUID_LEN);
    const bool withWuid = (subFunc == NET_SUBFUNC::ROAM_SERVING_REG && length == MSG_ROAM_SERVING_REG_WUID_LEN) ||
        (rsp && (length == MSG_ROAM_SERVING_REG_RSP_WUID_LEN || length == MSG_ROAM_SERVING_REG_RSP_PROFILE_WUID_LEN));
    if (data == nullptr || (length != expected && !withProfile && !withWuid)) {
        return RoamDecode::MALFORMED_LENGTH;
    }

    // decode into a temporary; the caller's message is written only after every check passes
    RoamingMessage out;
    out.subFunc = subFunc;
    out.version = data[0U];
    out.hopCount = data[1U];
    out.txnId = GET_UINT32(data, 2U);

    if (!knownVersion(out.version)) {
        return RoamDecode::BAD_VERSION;
    }

    if (subFunc == NET_SUBFUNC::ROAM_GEN_RSP) {
        out.rejectedSubFunc = data[6U];
        out.result = data[7U];
        msg = out;
        return RoamDecode::OK;
    }

    if (isHostGroup(subFunc)) {
        if (!readSGID(data, ROAM_HEADER_LEN, out.sgid)) {
            return RoamDecode::OUT_OF_RANGE;
        }

        if (isRequest(subFunc)) {
            if (!readSUID(data, 13U, out.suid)) {
                return RoamDecode::OUT_OF_RANGE;
            }
        }
        else {
            // an undefined status must not be read as a registration
            out.groupStatus = data[13U];
            if (out.groupStatus > RoamGroupStatus::REJECTED || !readProfile(data, 14U, out.profile)) {
                return RoamDecode::OUT_OF_RANGE;
            }
        }

        msg = out;
        return RoamDecode::OK;
    }

    if (isHostWuid(subFunc)) {
        // $000000 names no one and $FFFFFC and above are reserved addresses, never a system WUID
        out.wuid = GET_UINT24(data, ROAM_HEADER_LEN);
        if (out.wuid == 0U || out.wuid > ROAM_MAX_WUID) {
            return RoamDecode::OUT_OF_RANGE;
        }

        if (!isRequest(subFunc)) {
            // only a success names the bound unit; the remaining octets of any other answer are not read
            out.result = data[9U];
            if (out.result == RoamResult::SUCCESS) {
                if (!readSUID(data, 10U, out.suid) || !validParty(out.suid)) {
                    return RoamDecode::OUT_OF_RANGE;
                }

                // all zero octets name no group; anything else must name a group of a valid system
                bool noGroup = true;
                for (uint32_t i = 18U; i < MSG_ROAM_HOST_WUID_QUERY_RSP_LEN; i++) {
                    noGroup = noGroup && (data[i] == 0x00U);
                }

                if (!noGroup && (!readSGID(data, 18U, out.sgid) || out.sgid.groupId == 0U ||
                    !SUID::validIdentity(out.sgid.netId, out.sgid.sysId))) {
                    return RoamDecode::OUT_OF_RANGE;
                }
            }
        }

        msg = out;
        return RoamDecode::OK;
    }

    if (isGroup(subFunc)) {
        if (!readSGID(data, ROAM_HEADER_LEN, out.sgid)) {
            return RoamDecode::OUT_OF_RANGE;
        }

        switch (subFunc) {
        case NET_SUBFUNC::ROAM_GRP_SERVING_REG:
        case NET_SUBFUNC::ROAM_GRP_SERVING_DEREG:
            if (!readRfss(data, 13U, out.serving)) {
                return RoamDecode::OUT_OF_RANGE;
            }
            break;
        case NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP:
            out.result = data[13U];
            out.expires = GET_UINT32(data, 14U);
            if (!readProfile(data, 18U, out.profile)) {
                return RoamDecode::OUT_OF_RANGE;
            }
            break;
        case NET_SUBFUNC::ROAM_GRP_HOME_DEREG:
            if (!readRfss(data, 13U, out.serving)) {
                return RoamDecode::OUT_OF_RANGE;
            }

            // only Roamed (0) and Non-Roamed (1) are defined (BACA 5.5.5)
            out.qualifier = data[19U];
            if (out.qualifier > RoamQualifier::NON_ROAMED) {
                return RoamDecode::OUT_OF_RANGE;
            }
            break;
        case NET_SUBFUNC::ROAM_GRP_QUERY:
            if (!readRfss(data, 13U, out.serving)) {
                return RoamDecode::OUT_OF_RANGE;
            }

            // an undefined query type is answered GEN_PROC_UNSUPPORTED by the serving side, not dropped here
            out.queryType = data[19U];
            break;
        default:
            // GRP_SERVING_DEREG_RSP, GRP_HOME_DEREG_RSP and GRP_QUERY_RSP
            out.result = data[13U];
            break;
        }

        msg = out;
        return RoamDecode::OK;
    }

    if (!readSUID(data, ROAM_HEADER_LEN, out.suid)) {
        return RoamDecode::OUT_OF_RANGE;
    }

    switch (subFunc) {
    case NET_SUBFUNC::ROAM_SERVING_REG:
        if (!readRfss(data, 14U, out.serving)) {
            return RoamDecode::OUT_OF_RANGE;
        }

        // only Not Confirmed (0) and Confirmed (1) are defined (BACA 5.5.1(1)); an undefined value must not be read as
        //  a confirmed presence
        out.presence = data[20U];
        if (out.presence > RoamPresence::CONFIRMED) {
            return RoamDecode::OUT_OF_RANGE;
        }

        // the WUID the host holds is 0 (none) or an assignable WUID
        if (withWuid) {
            out.hasWuid = true;
            out.wuid = GET_UINT24(data, 21U);
            if (out.wuid > ROAM_MAX_WUID) {
                return RoamDecode::OUT_OF_RANGE;
            }
        }
        break;
    case NET_SUBFUNC::ROAM_SERVING_REG_RSP:
        out.result = data[14U];
        out.expires = GET_UINT32(data, 15U);
        out.access = data[19U];
        out.flags = data[20U];

        // an undefined access or flag value must not be read as a grant of service
        if (!validAccess(out.access) || !validFlags(out.flags)) {
            return RoamDecode::OUT_OF_RANGE;
        }

        // only a success carries a profile; u-dup and u-sec are booleans and the others are checked by valid()
        if (withProfile) {
            out.hasUnitProfile = true;
            out.unitProfile.unitCall = data[21U];
            out.unitProfile.priority = data[22U];
            out.unitProfile.fullDuplex = (data[23U] == 1U);
            out.unitProfile.secure = (data[24U] == 1U);
            out.unitProfile.availCheck = data[25U];
            out.unitProfile.prefSetup = data[26U];
            if (out.result != RoamResult::SUCCESS || data[23U] > 1U || data[24U] > 1U || !out.unitProfile.valid()) {
                return RoamDecode::OUT_OF_RANGE;
            }
        }

        // only a success carries the system WUID, last in the message: 0 (none available) or an assignable WUID
        if (withWuid) {
            out.hasWuid = true;
            out.wuid = GET_UINT24(data, length - 3U);
            if (out.result != RoamResult::SUCCESS || out.wuid > ROAM_MAX_WUID) {
                return RoamDecode::OUT_OF_RANGE;
            }
        }
        break;
    case NET_SUBFUNC::ROAM_SERVING_DEREG:
        if (!readRfss(data, 14U, out.serving)) {
            return RoamDecode::OUT_OF_RANGE;
        }
        break;
    case NET_SUBFUNC::ROAM_SERVING_DEREG_RSP:
    case NET_SUBFUNC::ROAM_HOME_DEREG_RSP:
        out.result = data[14U];
        break;
    case NET_SUBFUNC::ROAM_HOME_DEREG:
        // only Roamed (0) and Non-Roamed (1) are defined (BACA 5.5.5)
        out.qualifier = data[14U];
        if (out.qualifier > RoamQualifier::NON_ROAMED) {
            return RoamDecode::OUT_OF_RANGE;
        }
        break;
    case NET_SUBFUNC::ROAM_QUERY:
        // an undefined query type is answered GEN_PROC_UNSUPPORTED by the serving side, not dropped here
        out.queryType = data[14U];
        break;
    case NET_SUBFUNC::ROAM_QUERY_RSP:
        // interested is a boolean; the result is any code, an undefined one reads as a failure
        out.result = data[14U];
        out.interested = data[15U];
        if (out.interested > ROAM_INTERESTED) {
            return RoamDecode::OUT_OF_RANGE;
        }
        break;
    default:
        break;
    }

    msg = out;
    return RoamDecode::OK;
}

/* Decodes only the ROAMING common header. */

RoamDecode::E P25Roaming::decodeHeader(const uint8_t* data, uint32_t length, uint8_t& version, uint8_t& hopCount, uint32_t& txnId)
{
    if (data == nullptr || length < ROAM_HEADER_LEN) {
        return RoamDecode::MALFORMED_LENGTH;
    }

    version = data[0U];
    hopCount = data[1U];
    txnId = GET_UINT32(data, 2U);
    return RoamDecode::OK;
}

/* Gets the exact length of a single SUID announcement. */

uint32_t P25Roaming::announcementLength(uint8_t subFunc)
{
    switch (subFunc) {
    case NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID:
    case NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID:
        return MSG_ANNC_UNIT_REG_SUID_LEN;
    case NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID:
        return MSG_ANNC_GRP_AFFIL_SUID_LEN;
    default:
        return 0U;
    }
}

/* Gets the entry size of a bulk SUID announcement. */

uint32_t P25Roaming::bulkEntryLength(uint8_t subFunc)
{
    switch (subFunc) {
    case NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID:
        return MSG_ANNC_UNIT_REG_SUID_LEN;
    case NET_SUBFUNC::ANNC_SUBFUNC_AFFILS_SUID:
        return MSG_ANNC_GRP_AFFIL_SUID_LEN;
    default:
        return 0U;
    }
}

/* Encodes a single SUID announcement. */

uint32_t P25Roaming::encodeSuidAnnouncement(uint8_t subFunc, const SuidAnnouncement& entry, uint8_t* buffer, uint32_t bufferLen)
{
    const uint32_t length = announcementLength(subFunc);
    if (buffer == nullptr || length == 0U || bufferLen < length || !entry.suid.valid()) {
        return 0U;
    }

    const bool withTalkgroup = (length == MSG_ANNC_GRP_AFFIL_SUID_LEN);
    if (withTalkgroup && entry.talkgroup > ROAM_MAX_UNIT_ID) {
        return 0U;
    }

    writeAnnouncementEntry(withTalkgroup, entry, buffer, 0U);
    return length;
}

/* Decodes a single SUID announcement. */

bool P25Roaming::decodeSuidAnnouncement(uint8_t subFunc, const uint8_t* data, uint32_t length, SuidAnnouncement& entry)
{
    const uint32_t expected = announcementLength(subFunc);
    if (data == nullptr || expected == 0U || length != expected) {
        return false;
    }

    SuidAnnouncement out;
    if (!readAnnouncementEntry(expected == MSG_ANNC_GRP_AFFIL_SUID_LEN, data, 0U, out)) {
        return false;
    }

    entry = out;
    return true;
}

/* Encodes a bulk SUID announcement. */

std::vector<uint8_t> P25Roaming::encodeSuidBulk(uint8_t subFunc, const std::vector<SuidAnnouncement>& entries)
{
    const uint32_t entryLen = bulkEntryLength(subFunc);
    if (entryLen == 0U) {
        return std::vector<uint8_t>();
    }

    // the payload must fit one network frame
    if (entries.size() > (size_t)((DATA_PACKET_LENGTH - MSG_ANNC_SUID_BULK_HDR_LEN) / entryLen)) {
        return std::vector<uint8_t>();
    }

    const bool withTalkgroup = (entryLen == MSG_ANNC_GRP_AFFIL_SUID_LEN);
    for (const SuidAnnouncement& entry : entries) {
        if (!entry.suid.valid() || (withTalkgroup && entry.talkgroup > ROAM_MAX_UNIT_ID)) {
            return std::vector<uint8_t>();
        }
    }

    const uint32_t count = (uint32_t)entries.size();
    std::vector<uint8_t> payload(MSG_ANNC_SUID_BULK_HDR_LEN + (count * entryLen), 0x00U);
    SET_UINT32(count, payload.data(), 0U);

    uint32_t offs = MSG_ANNC_SUID_BULK_HDR_LEN;
    for (const SuidAnnouncement& entry : entries) {
        writeAnnouncementEntry(withTalkgroup, entry, payload.data(), offs);
        offs += entryLen;
    }

    return payload;
}

/* Decodes a bulk SUID announcement. */

bool P25Roaming::decodeSuidBulk(uint8_t subFunc, const uint8_t* data, uint32_t length, std::vector<SuidAnnouncement>& entries)
{
    const uint32_t entryLen = bulkEntryLength(subFunc);
    if (data == nullptr || entryLen == 0U || length < MSG_ANNC_SUID_BULK_HDR_LEN) {
        return false;
    }

    const uint32_t count = GET_UINT32(data, 0U);
    const uint32_t available = (length - MSG_ANNC_SUID_BULK_HDR_LEN) / entryLen;

    // count is compared first, so the multiplication below cannot overflow
    if (count != available || length != MSG_ANNC_SUID_BULK_HDR_LEN + (count * entryLen)) {
        return false;
    }

    const bool withTalkgroup = (entryLen == MSG_ANNC_GRP_AFFIL_SUID_LEN);
    std::vector<SuidAnnouncement> out;
    out.reserve(count);

    uint32_t offs = MSG_ANNC_SUID_BULK_HDR_LEN;
    for (uint32_t i = 0U; i < count; i++) {
        SuidAnnouncement entry;
        if (!readAnnouncementEntry(withTalkgroup, data, offs, entry)) {
            return false;
        }

        out.push_back(entry);
        offs += entryLen;
    }

    entries.swap(out);
    return true;
}

/* Builds the RPTC p25Roaming JSON object. */

json::object P25Roaming::buildConfig(uint32_t netId, uint32_t sysId, uint8_t rfssId, bool roaming, bool unitCall, bool systemWuid,
    uint32_t wuidStart, uint32_t wuidEnd, bool wuidRanges, const std::vector<RfssIdentity>& isgwSystems)
{
    uint32_t version = ROAM_CONFIG_VERSION;
    uint32_t rfss = rfssId;

    json::object roam = json::object();
    roam["version"].set<uint32_t>(version);
    roam["netId"].set<uint32_t>(netId);
    roam["sysId"].set<uint32_t>(sysId);
    roam["rfssId"].set<uint32_t>(rfss);

    // absent means roaming is offered, so a roaming peer's object is unchanged
    if (!roaming) {
        bool offersRoaming = false;
        roam["roaming"].set<bool>(offersRoaming);
    }

    // this build always reads the group call permission bits where it roams; absent means a peer built before them,
    //  which is sent the flags octet as before
    if (roaming) {
        uint32_t groupCallPermissionVersion = ROAM_CONFIG_GROUP_CALL_PERMISSION_VERSION;
        roam["groupCallPermission"].set<uint32_t>(groupCallPermissionVersion);
    }

    // absent means no unit call control, so an object without it is unchanged for older masters
    if (roaming && unitCall) {
        uint32_t unitCallVersion = ROAM_CONFIG_UNIT_CALL_VERSION;
        roam["unitCall"].set<uint32_t>(unitCallVersion);

        // this build always runs the confirmed group call procedures where it runs call control; absent means a peer
        //  built before them, which behaves as for an unconfirmed group
        uint32_t confirmedVersion = ROAM_CONFIG_CONFIRMED_GROUP_VERSION;
        roam["groupCallConfirmed"].set<uint32_t>(confirmedVersion);
    }

    // absent means the host assigns its roaming WUIDs itself, so an object without it is unchanged for older masters; the
    //  host's own pool lets the master check that every WUID it assigns lies inside it
    if (roaming && unitCall && systemWuid) {
        uint32_t systemWuidVersion = ROAM_CONFIG_SYSTEM_WUID_VERSION;
        roam["systemWuid"].set<uint32_t>(systemWuidVersion);
        roam["wuidStart"].set<uint32_t>(wuidStart);
        roam["wuidEnd"].set<uint32_t>(wuidEnd);
    }

    // absent means a peer that never takes the system's roaming WUID ranges, so an object without it is unchanged for
    //  older masters and an older peer is never sent them
    if (roaming && wuidRanges) {
        uint32_t wuidRangesVersion = ROAM_CONFIG_WUID_RANGES_VERSION;
        roam["wuidRanges"].set<uint32_t>(wuidRangesVersion);
    }

    // absent means a peer that is no ISSI gateway, so the object of every other peer is unchanged
    if (roaming && !isgwSystems.empty()) {
        json::array systems = json::array();
        for (const RfssIdentity& system : isgwSystems) {
            uint32_t systemNetId = system.netId;
            uint32_t systemSysId = system.sysId;
            json::object entry = json::object();
            entry["netId"].set<uint32_t>(systemNetId);
            entry["sysId"].set<uint32_t>(systemSysId);
            systems.push_back(json::value(entry));
        }

        uint32_t isgwVersion = ROAM_CONFIG_ISGW_VERSION;
        json::object isgw = json::object();
        isgw["version"].set<uint32_t>(isgwVersion);
        isgw["systems"].set<json::array>(systems);
        roam["isgw"].set<json::object>(isgw);
    }

    return roam;
}

/* Parses the RPTC p25Roaming object. */

bool P25Roaming::parseConfig(const json::object& config, RoamingPeerConfig& peer)
{
    auto it = config.find("p25Roaming");
    if (it == config.end() || !it->second.is<json::object>()) {
        return false;
    }

    const json::object& roam = it->second.get<json::object>();

    uint32_t version = 0U;
    uint32_t netId = 0U;
    uint32_t sysId = 0U;
    uint32_t rfssId = 0U;
    // a later version is accepted and negotiated down to the one this build implements, so a newer peer still roams
    if (!readConfigNumber(roam, "version", true, version) || version < ROAM_MIN_VERSION) {
        return false;
    }

    if (!readConfigNumber(roam, "netId", true, netId) || !readConfigNumber(roam, "sysId", true, sysId)) {
        return false;
    }

    // an absent rfssId is a downstream FNE (0); a present but invalid one is rejected
    if (!readConfigNumber(roam, "rfssId", false, rfssId)) {
        return false;
    }

    if (!SUID::validIdentity(netId, sysId) || rfssId > 0xFFU) {
        return false;
    }

    // an absent roaming member offers roaming; a present but non-boolean one is rejected
    bool offersRoaming = true;
    auto roamingIt = roam.find("roaming");
    if (roamingIt != roam.end()) {
        if (!roamingIt->second.is<bool>()) {
            return false;
        }

        offersRoaming = roamingIt->second.get<bool>();
    }

    // an absent unitCall member offers no unit call control; a present but non-numeric one is rejected, and any version
    //  from the one this build implements upward is an offer (the link uses the version this build implements)
    uint32_t unitCall = 0U;
    if (!readConfigNumber(roam, "unitCall", false, unitCall)) {
        return false;
    }

    // system WUIDs follow the same rule; they are offered only with unit call control and the host's own pool
    uint32_t systemWuid = 0U;
    uint32_t wuidStart = 0U;
    uint32_t wuidEnd = 0U;
    if (!readConfigNumber(roam, "systemWuid", false, systemWuid) || !readConfigNumber(roam, "wuidStart", false, wuidStart) ||
        !readConfigNumber(roam, "wuidEnd", false, wuidEnd)) {
        return false;
    }

    // the confirmed group call procedures follow the same rule; they are offered only with unit call control
    uint32_t confirmedGroup = 0U;
    if (!readConfigNumber(roam, "groupCallConfirmed", false, confirmedGroup)) {
        return false;
    }

    // the group call permission bits follow the same rule; they are offered with roaming
    uint32_t groupCallPermission = 0U;
    if (!readConfigNumber(roam, "groupCallPermission", false, groupCallPermission)) {
        return false;
    }

    // the roaming WUID ranges follow the same rule; they are offered with roaming
    uint32_t wuidRanges = 0U;
    if (!readConfigNumber(roam, "wuidRanges", false, wuidRanges)) {
        return false;
    }

    peer.unitCall = offersRoaming && unitCall >= ROAM_CONFIG_UNIT_CALL_VERSION;
    peer.systemWuid = peer.unitCall && systemWuid >= ROAM_CONFIG_SYSTEM_WUID_VERSION && wuidStart != 0U && wuidEnd != 0U;
    peer.wuidStart = peer.systemWuid ? wuidStart : 0U;
    peer.wuidEnd = peer.systemWuid ? wuidEnd : 0U;
    peer.confirmedGroup = peer.unitCall && confirmedGroup >= ROAM_CONFIG_CONFIRMED_GROUP_VERSION;
    peer.groupCallPermission = offersRoaming && groupCallPermission >= ROAM_CONFIG_GROUP_CALL_PERMISSION_VERSION;
    // an ISSI gateway lists the remote systems it serves; a present but malformed object is rejected like any member
    bool isgw = false;
    std::vector<RfssIdentity> isgwSystems;
    if (!readIsgwConfig(roam, netId, sysId, isgw, isgwSystems)) {
        return false;
    }

    peer.wuidRanges = offersRoaming && wuidRanges >= ROAM_CONFIG_WUID_RANGES_VERSION;
    peer.isgw = offersRoaming && isgw;
    peer.isgwSystems = peer.isgw ? isgwSystems : std::vector<RfssIdentity>();
    peer.roaming = offersRoaming;
    peer.netId = netId;
    peer.sysId = sysId;
    peer.rfssId = (uint8_t)rfssId;
    peer.version = (version < ROAM_VERSION) ? (uint8_t)version : ROAM_VERSION;
    return true;
}

/* Encodes ROAM_HOST_WUID_RANGES. */

uint32_t P25Roaming::encodeHostWuidRanges(uint8_t version, const std::vector<WuidRange>& ranges, uint8_t* buffer, uint32_t bufferLen)
{
    if (buffer == nullptr || !knownVersion(version) || ranges.size() > ROAM_HOST_WUID_RANGES_MAX) {
        return 0U;
    }

    const uint32_t length = MSG_ROAM_HOST_WUID_RANGES_HDR_LEN + (uint32_t)ranges.size() * ROAM_HOST_WUID_RANGE_LEN;
    if (bufferLen < length) {
        return 0U;
    }

    for (const WuidRange& range : ranges) {
        if (!range.valid()) {
            return 0U;
        }
    }

    ::memset(buffer, 0x00U, length);

    // unsolicited and never relayed: no transaction to match, and the hop count is the originator's
    buffer[0U] = version;                                                           // Version
    buffer[1U] = ROAM_DEFAULT_HOP_COUNT;                                            // Hop Count
    SET_UINT32(0U, buffer, 2U);                                                     // Transaction ID
    buffer[6U] = (uint8_t)ranges.size();                                            // Range Count

    uint32_t offset = MSG_ROAM_HOST_WUID_RANGES_HDR_LEN;
    for (const WuidRange& range : ranges) {
        SET_UINT24(range.start, buffer, offset);                                    // First WUID
        SET_UINT24(range.end, buffer, offset + 3U);                                 // Last WUID
        offset += ROAM_HOST_WUID_RANGE_LEN;
    }

    return length;
}

/* Decodes ROAM_HOST_WUID_RANGES. */

RoamDecode::E P25Roaming::decodeHostWuidRanges(const uint8_t* data, uint32_t length, std::vector<WuidRange>& ranges)
{
    if (data == nullptr || length < MSG_ROAM_HOST_WUID_RANGES_HDR_LEN) {
        return RoamDecode::MALFORMED_LENGTH;
    }

    if (!knownVersion(data[0U])) {
        return RoamDecode::BAD_VERSION;
    }

    const uint32_t count = data[6U];
    if (count > ROAM_HOST_WUID_RANGES_MAX) {
        return RoamDecode::OUT_OF_RANGE;
    }

    // the count names every octet that follows: a short or padded message is not read
    if (length != MSG_ROAM_HOST_WUID_RANGES_HDR_LEN + count * ROAM_HOST_WUID_RANGE_LEN) {
        return RoamDecode::MALFORMED_LENGTH;
    }

    std::vector<WuidRange> out;
    out.reserve(count);
    for (uint32_t i = 0U; i < count; i++) {
        const uint32_t offset = MSG_ROAM_HOST_WUID_RANGES_HDR_LEN + i * ROAM_HOST_WUID_RANGE_LEN;

        WuidRange range;
        range.start = GET_UINT24(data, offset);
        range.end = GET_UINT24(data, offset + 3U);

        // $000000 names no one and $FFFFFC and above are reserved addresses, never a roaming WUID
        if (!range.valid()) {
            return RoamDecode::OUT_OF_RANGE;
        }

        out.push_back(range);
    }

    ranges = out;
    return RoamDecode::OK;
}

/* Encodes ROAM_ISGW_ROLE. */

uint32_t P25Roaming::encodeIsgwRole(uint8_t version, uint8_t role, uint32_t epoch, uint8_t* buffer, uint32_t bufferLen)
{
    if (buffer == nullptr || bufferLen < MSG_ROAM_ISGW_ROLE_LEN || !knownVersion(version) || role > RoamIsgwRole::ACTIVE ||
        epoch == 0U) {
        return 0U;
    }

    ::memset(buffer, 0x00U, MSG_ROAM_ISGW_ROLE_LEN);

    // unsolicited and never relayed: no transaction to match, and the hop count is the originator's
    buffer[0U] = version;                                                           // Version
    buffer[1U] = ROAM_DEFAULT_HOP_COUNT;                                            // Hop Count
    SET_UINT32(0U, buffer, 2U);                                                     // Transaction ID
    buffer[6U] = role;                                                              // Role
    SET_UINT32(epoch, buffer, 7U);                                                  // Epoch
    return MSG_ROAM_ISGW_ROLE_LEN;
}

/* Decodes ROAM_ISGW_ROLE. */

RoamDecode::E P25Roaming::decodeIsgwRole(const uint8_t* data, uint32_t length, uint8_t& role, uint32_t& epoch)
{
    if (data == nullptr || length != MSG_ROAM_ISGW_ROLE_LEN) {
        return RoamDecode::MALFORMED_LENGTH;
    }

    if (!knownVersion(data[0U])) {
        return RoamDecode::BAD_VERSION;
    }

    // epoch 0 names no election, so no role can be held for it
    const uint32_t decodedEpoch = GET_UINT32(data, 7U);
    if (data[6U] > RoamIsgwRole::ACTIVE || decodedEpoch == 0U) {
        return RoamDecode::OUT_OF_RANGE;
    }

    role = data[6U];
    epoch = decodedEpoch;
    return RoamDecode::OK;
}

/* Encodes ROAM_ISGW_STATUS. */

uint32_t P25Roaming::encodeIsgwStatus(uint8_t version, bool ready, uint8_t role, uint32_t epoch, uint8_t* buffer, uint32_t bufferLen)
{
    if (buffer == nullptr || bufferLen < MSG_ROAM_ISGW_STATUS_LEN || !knownVersion(version) || role > RoamIsgwRole::ACTIVE ||
        (role == RoamIsgwRole::ACTIVE && epoch == 0U)) {
        return 0U;
    }

    ::memset(buffer, 0x00U, MSG_ROAM_ISGW_STATUS_LEN);

    buffer[0U] = version;                                                           // Version
    buffer[1U] = ROAM_DEFAULT_HOP_COUNT;                                            // Hop Count
    SET_UINT32(0U, buffer, 2U);                                                     // Transaction ID
    buffer[6U] = ready ? ROAM_ISGW_READY : 0x00U;                                   // Flags
    buffer[7U] = role;                                                              // Role Held
    SET_UINT32(epoch, buffer, 8U);                                                  // Epoch Held
    return MSG_ROAM_ISGW_STATUS_LEN;
}

/* Decodes ROAM_ISGW_STATUS. */

RoamDecode::E P25Roaming::decodeIsgwStatus(const uint8_t* data, uint32_t length, bool& ready, uint8_t& role, uint32_t& epoch)
{
    if (data == nullptr || length != MSG_ROAM_ISGW_STATUS_LEN) {
        return RoamDecode::MALFORMED_LENGTH;
    }

    if (!knownVersion(data[0U])) {
        return RoamDecode::BAD_VERSION;
    }

    // a gateway may hold the standby role before its first epoch, never the active one
    const uint32_t decodedEpoch = GET_UINT32(data, 8U);
    if (data[7U] > RoamIsgwRole::ACTIVE || (data[7U] == RoamIsgwRole::ACTIVE && decodedEpoch == 0U)) {
        return RoamDecode::OUT_OF_RANGE;
    }

    // the flags bits other than ready are reserved; they are ignored so a later build may define them
    ready = (data[6U] & ROAM_ISGW_READY) != 0x00U;
    role = data[7U];
    epoch = decodedEpoch;
    return RoamDecode::OK;
}

/* Encodes ROAM_ISGW_ENVELOPE. */

uint32_t P25Roaming::encodeIsgwEnvelope(uint8_t version, const IsgwEnvelope& envelope, uint8_t* buffer, uint32_t bufferLen)
{
    const uint32_t messageLen = (uint32_t)envelope.message.size();
    if (buffer == nullptr || !knownVersion(version) || envelope.epoch == 0U || isIsgw(envelope.subFunc) ||
        messageLen < ROAM_HEADER_LEN || messageLen > ROAM_ISGW_INNER_MAX_LEN) {
        return 0U;
    }

    // a system of a WACN in BEE00 - BEEFF is never carried (see AGENTS.md)
    if (!SUID::validIdentity(envelope.netId, envelope.sysId) ||
        (envelope.netId >= ROAM_WACN_PROTECTED_START && envelope.netId <= ROAM_WACN_PROTECTED_END)) {
        return 0U;
    }

    const uint32_t length = MSG_ROAM_ISGW_ENVELOPE_HDR_LEN + messageLen;
    if (bufferLen < length) {
        return 0U;
    }

    // never relayed: the carried message keeps its own transaction ID and hop count
    buffer[0U] = version;                                                           // Version
    buffer[1U] = ROAM_DEFAULT_HOP_COUNT;                                            // Hop Count
    SET_UINT32(0U, buffer, 2U);                                                     // Transaction ID
    SET_UINT32(envelope.epoch, buffer, 6U);                                         // Epoch
    SET_UINT24(envelope.netId, buffer, 10U);                                        // Remote WACN ID
    SET_UINT16(envelope.sysId, buffer, 13U);                                        // Remote System ID
    buffer[15U] = envelope.subFunc;                                                 // Carried Sub-Function
    ::memcpy(buffer + MSG_ROAM_ISGW_ENVELOPE_HDR_LEN, envelope.message.data(), messageLen);  // Carried Message
    return length;
}

/* Decodes ROAM_ISGW_ENVELOPE. */

RoamDecode::E P25Roaming::decodeIsgwEnvelope(const uint8_t* data, uint32_t length, IsgwEnvelope& envelope)
{
    if (data == nullptr || length < MSG_ROAM_ISGW_ENVELOPE_HDR_LEN + ROAM_HEADER_LEN ||
        length > MSG_ROAM_ISGW_ENVELOPE_MAX_LEN) {
        return RoamDecode::MALFORMED_LENGTH;
    }

    if (!knownVersion(data[0U])) {
        return RoamDecode::BAD_VERSION;
    }

    const uint32_t epoch = GET_UINT32(data, 6U);
    const uint32_t netId = GET_UINT24(data, 10U);
    const uint32_t sysId = GET_UINT16(data, 13U);
    if (epoch == 0U || !SUID::validIdentity(netId, sysId) ||
        (netId >= ROAM_WACN_PROTECTED_START && netId <= ROAM_WACN_PROTECTED_END)) {
        return RoamDecode::OUT_OF_RANGE;
    }

    // an envelope never carries another, nor a role or status, which belong to the gateway link itself
    const uint8_t subFunc = data[15U];
    if (isIsgw(subFunc)) {
        return RoamDecode::UNKNOWN_SUBFUNC;
    }

    envelope.epoch = epoch;
    envelope.netId = netId;
    envelope.sysId = sysId;
    envelope.subFunc = subFunc;
    envelope.message.assign(data + MSG_ROAM_ISGW_ENVELOPE_HDR_LEN, data + length);
    return RoamDecode::OK;
}

/* Sorts ranges by first WUID and joins those that overlap or adjoin. */

std::vector<WuidRange> P25Roaming::mergeWuidRanges(std::vector<WuidRange> ranges)
{
    ranges.erase(std::remove_if(ranges.begin(), ranges.end(), [](const WuidRange& range) { return !range.valid(); }), ranges.end());
    std::sort(ranges.begin(), ranges.end(), [](const WuidRange& a, const WuidRange& b) {
        return (a.start != b.start) ? (a.start < b.start) : (a.end < b.end);
    });

    std::vector<WuidRange> merged;
    for (const WuidRange& range : ranges) {
        // end is at most ROAM_MAX_WUID, so end + 1 cannot overflow
        if (!merged.empty() && range.start <= merged.back().end + 1U) {
            merged.back().end = std::max(merged.back().end, range.end);
        }
        else {
            merged.push_back(range);
        }
    }

    return merged;
}

/* Encodes the RPTC ACK payload. */

uint32_t P25Roaming::encodeConfigAck(uint8_t* payload, uint32_t payloadLen, bool capable, uint32_t netId, uint32_t sysId, bool unitCall,
    uint8_t version, bool systemWuid, bool confirmedGroup, bool talkerSuid, bool groupCallPermission, bool isgw)
{
    if (payload == nullptr || payloadLen < 1U) {
        return 0U;
    }

    if (!capable) {
        payload[0U] = CONFIG_ACK_ALT_DIAG_PORT;
        return 1U;
    }

    if (payloadLen < CONFIG_ACK_ROAMING_LEN || !SUID::validIdentity(netId, sysId) || !knownVersion(version)) {
        return 0U;
    }

    // older peers read only bits 7 and 6 of byte 0, so the unit call control bit is invisible to them; a peer built
    //  before the version octet reads bytes 0 - 5 and ignores byte 6
    //  system WUIDs are assigned only on a link that also has unit call control
    //  the confirmed group call procedures likewise run only with unit call control
    payload[0U] = CONFIG_ACK_ALT_DIAG_PORT | CONFIG_ACK_ROAMING_CAPABLE | (unitCall ? CONFIG_ACK_UNIT_CALL : 0U) |
        ((unitCall && systemWuid) ? CONFIG_ACK_SYSTEM_WUID : 0U) |
        ((unitCall && confirmedGroup) ? CONFIG_ACK_CONFIRMED_GROUP : 0U) |
        (talkerSuid ? CONFIG_ACK_TALKER_SUID : 0U) |
        (groupCallPermission ? CONFIG_ACK_GROUP_CALL_PERMISSION : 0U) |
        (isgw ? CONFIG_ACK_ISGW : 0U);                                              // Flags
    SET_UINT24(netId, payload, 1U);                                                 // Master WACN ID
    SET_UINT16(sysId, payload, 4U);                                                 // Master System ID
    payload[6U] = version;                                                          // Negotiated Version
    return CONFIG_ACK_ROAMING_LEN;
}

/* Decodes the RPTC ACK payload. */

bool P25Roaming::decodeConfigAck(const uint8_t* payload, uint32_t length, bool& capable, uint32_t& netId, uint32_t& sysId,
    bool* unitCall, uint8_t* version, bool* systemWuid, bool* confirmedGroup, bool* talkerSuid, bool* groupCallPermission, bool* isgw)
{
    if (payload == nullptr || length < 1U) {
        return false;
    }

    if ((payload[0U] & CONFIG_ACK_ROAMING_CAPABLE) == 0x00U) {
        capable = false;
        if (unitCall != nullptr) {
            *unitCall = false;
        }
        if (systemWuid != nullptr) {
            *systemWuid = false;
        }
        if (confirmedGroup != nullptr) {
            *confirmedGroup = false;
        }
        if (talkerSuid != nullptr) {
            *talkerSuid = false;
        }
        if (groupCallPermission != nullptr) {
            *groupCallPermission = false;
        }
        if (isgw != nullptr) {
            *isgw = false;
        }
        return true;
    }

    if (length < CONFIG_ACK_ROAMING_V1_LEN) {
        return false;
    }

    const uint32_t masterNetId = GET_UINT24(payload, 1U);
    const uint32_t masterSysId = GET_UINT16(payload, 4U);
    if (!SUID::validIdentity(masterNetId, masterSysId)) {
        return false;
    }

    // A master built before the version octet negotiated version 1. Its RPTC ACK still runs past byte 5, because the
    //  ACK frame always carries 4 zero bytes after the payload, so a zero byte 6 is that padding and reads as version 1;
    //  a later master states the link's version, which is never 0.
    uint8_t masterVersion = ROAM_MIN_VERSION;
    if (length >= CONFIG_ACK_ROAMING_LEN && payload[6U] != 0x00U) {
        masterVersion = payload[6U];
    }

    capable = true;
    netId = masterNetId;
    sysId = masterSysId;
    if (unitCall != nullptr) {
        *unitCall = (payload[0U] & CONFIG_ACK_UNIT_CALL) != 0x00U;
    }
    if (systemWuid != nullptr) {
        *systemWuid = (payload[0U] & (CONFIG_ACK_UNIT_CALL | CONFIG_ACK_SYSTEM_WUID)) == (CONFIG_ACK_UNIT_CALL | CONFIG_ACK_SYSTEM_WUID);
    }
    if (confirmedGroup != nullptr) {
        *confirmedGroup = (payload[0U] & (CONFIG_ACK_UNIT_CALL | CONFIG_ACK_CONFIRMED_GROUP)) == (CONFIG_ACK_UNIT_CALL | CONFIG_ACK_CONFIRMED_GROUP);
    }
    if (talkerSuid != nullptr) {
        *talkerSuid = (payload[0U] & CONFIG_ACK_TALKER_SUID) != 0x00U;
    }
    if (groupCallPermission != nullptr) {
        *groupCallPermission = (payload[0U] & CONFIG_ACK_GROUP_CALL_PERMISSION) != 0x00U;
    }
    if (isgw != nullptr) {
        *isgw = (payload[0U] & CONFIG_ACK_ISGW) != 0x00U;
    }
    if (version != nullptr) {
        *version = (masterVersion < ROAM_VERSION) ? masterVersion : ROAM_VERSION;
    }
    return true;
}

/* Checks whether a ROAMING protocol version is one this build implements. */

bool P25Roaming::knownVersion(uint8_t version)
{
    return version >= ROAM_MIN_VERSION && version <= ROAM_VERSION;
}

/* Answers a received ROAMING message whose version this build does not implement. */

uint32_t P25Roaming::encodeVersionReject(uint8_t subFunc, const uint8_t* data, uint32_t length, uint8_t* buffer, uint32_t bufferLen)
{
    // the transaction ID sits at the same offset in every version's common header; only a request is answered
    if (data == nullptr || length < ROAM_HEADER_LEN || knownVersion(data[0U]) || !isRequest(subFunc)) {
        return 0U;
    }

    RoamingMessage rsp;
    rsp.subFunc = NET_SUBFUNC::ROAM_GEN_RSP;
    rsp.txnId = GET_UINT32(data, 2U);
    rsp.rejectedSubFunc = subFunc;
    rsp.result = RoamResult::GEN_PROC_UNSUPPORTED;
    return encode(rsp, buffer, bufferLen);
}

/* Writes the source WACN ID and System ID into a GRANT_REQ message. */

bool P25Roaming::encodeGrantSource(uint8_t* buffer, uint32_t length, uint32_t netId, uint32_t sysId)
{
    if (buffer == nullptr || length < ROAM_GRANT_REQ_LEN || !SUID::validSystem(netId, sysId)) {
        return false;
    }

    SET_UINT24(netId, buffer, 4U);                                                  // Source WACN ID
    SET_UINT16(sysId, buffer, 7U);                                                  // Source System ID
    return true;
}

/* Reads the source WACN ID and System ID from a GRANT_REQ message. */

bool P25Roaming::decodeGrantSource(const uint8_t* buffer, uint32_t length, uint32_t& netId, uint32_t& sysId)
{
    if (buffer == nullptr || length < ROAM_GRANT_REQ_LEN) {
        return false;
    }

    const uint32_t srcNetId = GET_UINT24(buffer, 4U);
    const uint32_t srcSysId = GET_UINT16(buffer, 7U);
    if (!SUID::validSystem(srcNetId, srcSysId)) {
        return false;
    }

    netId = srcNetId;
    sysId = srcSysId;
    return true;
}

/* Writes the talker SUID field at an offset of a message. */

bool P25Roaming::encodeTalkerSuid(uint8_t* buffer, uint32_t length, uint32_t offset, const SUID& talker)
{
    if (buffer == nullptr || offset > length || length - offset < ROAM_TALKER_SUID_LEN) {
        return false;
    }

    if (!validParty(talker)) {
        ::memset(buffer + offset, 0x00U, ROAM_TALKER_SUID_LEN);
        return false;
    }

    writeSUID(talker, buffer, offset);
    return true;
}

/* Reads the talker SUID field at an offset of a message. */

bool P25Roaming::decodeTalkerSuid(const uint8_t* buffer, uint32_t length, uint32_t offset, SUID& talker)
{
    if (buffer == nullptr || offset > length || length - offset < ROAM_TALKER_SUID_LEN) {
        return false;
    }

    SUID suid;
    if (!readSUID(buffer, offset, suid) || !validParty(suid)) {
        return false;
    }

    talker = suid;
    return true;
}

/* Reads an untrusted JSON number as an exact unsigned integer. */

bool P25Roaming::readConfigNumber(const json::object& object, const char* key, bool required, uint32_t& value)
{
    auto it = object.find(key);
    if (it == object.end()) {
        value = 0U;
        return !required;
    }

    // a value already typed as an integer (locally built objects) is exact
    if (!it->second.is<double>()) {
        if (!it->second.is<uint32_t>()) {
            return false;
        }

        value = it->second.get<uint32_t>();
        return true;
    }

    // validate the double before any integer conversion; the conversion of an out-of-range double is undefined

    const double number = it->second.get<double>();
    if (!(number >= 0.0) || number != std::floor(number) || number > (double)UINT32_MAX) {
        return false;
    }

    value = (uint32_t)number;
    return true;
}

/* Reads the "isgw" member of an RPTC p25Roaming object. */

bool P25Roaming::readIsgwConfig(const json::object& roam, uint32_t netId, uint32_t sysId, bool& isgw,
    std::vector<RfssIdentity>& systems)
{
    isgw = false;
    systems.clear();

    auto it = roam.find("isgw");
    if (it == roam.end()) {
        return true;
    }

    if (!it->second.is<json::object>()) {
        return false;
    }

    const json::object& object = it->second.get<json::object>();
    uint32_t version = 0U;
    if (!readConfigNumber(object, "version", true, version)) {
        return false;
    }

    auto listIt = object.find("systems");
    if (listIt == object.end() || !listIt->second.is<json::array>()) {
        return false;
    }

    const json::array& list = listIt->second.get<json::array>();
    if (list.empty() || list.size() > ROAM_ISGW_MAX_SYSTEMS) {
        return false;
    }

    std::vector<RfssIdentity> listed;
    for (const json::value& value : list) {
        if (!value.is<json::object>()) {
            return false;
        }

        RfssIdentity system;
        const json::object& entry = value.get<json::object>();
        if (!readConfigNumber(entry, "netId", true, system.netId) || !readConfigNumber(entry, "sysId", true, system.sysId)) {
            return false;
        }

        // a gateway never speaks for its own system, for a system of a WACN in BEE00 - BEEFF (see AGENTS.md), or for
        //  one system twice
        if (!SUID::validIdentity(system.netId, system.sysId) || (system.netId == netId && system.sysId == sysId) ||
            (system.netId >= ROAM_WACN_PROTECTED_START && system.netId <= ROAM_WACN_PROTECTED_END)) {
            return false;
        }

        for (const RfssIdentity& other : listed) {
            if (other.netId == system.netId && other.sysId == system.sysId) {
                return false;
            }
        }

        listed.push_back(system);
    }

    // a well formed object of a version below the one this build reads offers nothing
    isgw = version >= ROAM_CONFIG_ISGW_VERSION;
    if (isgw) {
        systems = listed;
    }

    return true;
}

/* Checks that a SUID names an assigned system and a nonzero Unit ID. */

bool P25Roaming::validParty(const SUID& suid)
{
    return suid.valid() && suid.unitId != 0U && SUID::validIdentity(suid.netId, suid.sysId);
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Writes a SUID field group. */

void P25Roaming::writeSUID(const SUID& suid, uint8_t* buffer, uint32_t offset)
{
    SET_UINT24(suid.netId, buffer, offset);                                         // WACN ID
    SET_UINT16(suid.sysId, buffer, offset + 3U);                                    // System ID
    SET_UINT24(suid.unitId, buffer, offset + 5U);                                   // Unit ID
}

/* Reads and range-checks a SUID field group. */

bool P25Roaming::readSUID(const uint8_t* buffer, uint32_t offset, SUID& suid)
{
    const uint32_t netId = GET_UINT24(buffer, offset);
    const uint32_t sysId = GET_UINT16(buffer, offset + 3U);
    const uint32_t unitId = GET_UINT24(buffer, offset + 5U);
    if (!SUID::validSystem(netId, sysId)) {
        return false;
    }

    suid.netId = netId;
    suid.sysId = sysId;
    suid.unitId = unitId;
    return true;
}

/* Writes an RFSS identity field group. */

void P25Roaming::writeRfss(const RfssIdentity& rfss, uint8_t* buffer, uint32_t offset)
{
    SET_UINT24(rfss.netId, buffer, offset);                                         // WACN ID
    SET_UINT16(rfss.sysId, buffer, offset + 3U);                                    // System ID
    buffer[offset + 5U] = rfss.rfssId;                                              // RFSS ID
}

/* Reads and range-checks an RFSS identity field group. */

bool P25Roaming::readRfss(const uint8_t* buffer, uint32_t offset, RfssIdentity& rfss)
{
    const uint32_t netId = GET_UINT24(buffer, offset);
    const uint32_t sysId = GET_UINT16(buffer, offset + 3U);
    if (!SUID::validSystem(netId, sysId)) {
        return false;
    }

    rfss.netId = netId;
    rfss.sysId = sysId;
    rfss.rfssId = buffer[offset + 5U];
    return true;
}

/* Writes an SGID field group. */

void P25Roaming::writeSGID(const SGID& sgid, uint8_t* buffer, uint32_t offset)
{
    SET_UINT24(sgid.netId, buffer, offset);                                         // WACN ID
    SET_UINT16(sgid.sysId, buffer, offset + 3U);                                    // System ID
    SET_UINT16(sgid.groupId, buffer, offset + 5U);                                  // Group ID
}

/* Reads and range-checks an SGID field group. */

bool P25Roaming::readSGID(const uint8_t* buffer, uint32_t offset, SGID& sgid)
{
    const uint32_t netId = GET_UINT24(buffer, offset);
    const uint32_t sysId = GET_UINT16(buffer, offset + 3U);
    const uint32_t groupId = GET_UINT16(buffer, offset + 5U);
    if (!SUID::validSystem(netId, sysId)) {
        return false;
    }

    sgid.netId = netId;
    sgid.sysId = sysId;
    sgid.groupId = groupId;
    return true;
}

/* Writes a group service profile field group. */

void P25Roaming::writeProfile(const GroupServiceProfile& profile, uint8_t* buffer, uint32_t offset)
{
    // an absent attribute is written as zero, whatever its value in the structure
    SET_UINT16(profile.present, buffer, offset);                                    // Presence
    buffer[offset + 2U] = profile.has(ROAM_GSP_ACCESS) ? profile.access : 0U;       // g-access
    if (profile.has(ROAM_GSP_AGROUP)) {
        writeSGID(profile.announcementGroup, buffer, offset + 3U);                  // g-agroup
    }
    buffer[offset + 10U] = profile.has(ROAM_GSP_PRIORITY) ? profile.priority : 0U;  // g-pri
    buffer[offset + 11U] = profile.has(ROAM_GSP_ECAP) ? profile.emergencyCapable : 0U; // g-ecap
    buffer[offset + 12U] = profile.has(ROAM_GSP_EPREEMPT) ? profile.emergencyPreemption : 0U; // g-eprempt
    if (profile.has(ROAM_GSP_RFHANGT)) {
        SET_UINT16(profile.rfHangTime, buffer, offset + 13U);                       // g-rfhangt
    }
    if (profile.has(ROAM_GSP_CCSETUPT)) {
        SET_UINT16(profile.ccSetupTime, buffer, offset + 15U);                      // g-ccsetupT
    }
    buffer[offset + 17U] = profile.has(ROAM_GSP_INTMODE) ? profile.interruptMode : 0U; // g-intmode
    buffer[offset + 18U] = profile.has(ROAM_GSP_SEC) ? profile.security : 0U;      // g-sec
    buffer[offset + 19U] = profile.has(ROAM_GSP_IC) ? profile.interconnect : 0U;   // g-ic
    buffer[offset + 20U] = profile.has(ROAM_GSP_ICSECSTART) ? profile.interconnectSecure : 0U; // g-icsecstart
}

/* Reads and range-checks a group service profile field group. */

bool P25Roaming::readProfile(const uint8_t* buffer, uint32_t offset, GroupServiceProfile& profile)
{
    GroupServiceProfile out;
    out.present = (uint16_t)GET_UINT16(buffer, offset);
    if ((out.present & ~ROAM_GSP_ALL) != 0U) {
        return false;
    }

    SGID agroup;
    if (!readSGID(buffer, offset + 3U, agroup)) {
        return false;
    }

    const uint8_t access = buffer[offset + 2U];
    const uint8_t priority = buffer[offset + 10U];
    const uint8_t ecap = buffer[offset + 11U];
    const uint8_t eprempt = buffer[offset + 12U];
    const uint16_t rfHangTime = (uint16_t)GET_UINT16(buffer, offset + 13U);
    const uint16_t ccSetupTime = (uint16_t)GET_UINT16(buffer, offset + 15U);
    const uint8_t intmode = buffer[offset + 17U];
    const uint8_t sec = buffer[offset + 18U];
    const uint8_t ic = buffer[offset + 19U];
    const uint8_t icsec = buffer[offset + 20U];

    // an absent attribute must be zero on the wire, so a field is never read without its presence bit
    const bool agroupZero = (agroup.netId == 0U && agroup.sysId == 0U && agroup.groupId == 0U);
    if ((!out.has(ROAM_GSP_ACCESS) && access != 0U) || (!out.has(ROAM_GSP_AGROUP) && !agroupZero) ||
        (!out.has(ROAM_GSP_PRIORITY) && priority != 0U) || (!out.has(ROAM_GSP_ECAP) && ecap != 0U) ||
        (!out.has(ROAM_GSP_EPREEMPT) && eprempt != 0U) || (!out.has(ROAM_GSP_RFHANGT) && rfHangTime != 0U) ||
        (!out.has(ROAM_GSP_CCSETUPT) && ccSetupTime != 0U) || (!out.has(ROAM_GSP_INTMODE) && intmode != 0U) ||
        (!out.has(ROAM_GSP_SEC) && sec != 0U) || (!out.has(ROAM_GSP_IC) && ic != 0U) ||
        (!out.has(ROAM_GSP_ICSECSTART) && icsec != 0U)) {
        return false;
    }

    // a present attribute replaces its BACA default
    if (out.has(ROAM_GSP_ACCESS)) {
        out.access = access;
    }
    if (out.has(ROAM_GSP_AGROUP)) {
        out.announcementGroup = agroup;
    }
    if (out.has(ROAM_GSP_PRIORITY)) {
        out.priority = priority;
    }
    if (out.has(ROAM_GSP_ECAP)) {
        out.emergencyCapable = ecap;
    }
    if (out.has(ROAM_GSP_EPREEMPT)) {
        out.emergencyPreemption = eprempt;
    }
    if (out.has(ROAM_GSP_RFHANGT)) {
        out.rfHangTime = rfHangTime;
    }
    if (out.has(ROAM_GSP_CCSETUPT)) {
        out.ccSetupTime = ccSetupTime;
    }
    if (out.has(ROAM_GSP_INTMODE)) {
        out.interruptMode = intmode;
    }
    if (out.has(ROAM_GSP_SEC)) {
        out.security = sec;
    }
    if (out.has(ROAM_GSP_IC)) {
        out.interconnect = ic;
    }
    if (out.has(ROAM_GSP_ICSECSTART)) {
        out.interconnectSecure = icsec;
    }

    if (!out.valid()) {
        return false;
    }

    profile = out;
    return true;
}

/* Writes one SUID announcement entry. */

void P25Roaming::writeAnnouncementEntry(bool withTalkgroup, const SuidAnnouncement& entry, uint8_t* buffer, uint32_t offset)
{
    SET_UINT24(entry.suid.unitId, buffer, offset);                                  // Unit ID
    if (withTalkgroup) {
        SET_UINT24(entry.talkgroup, buffer, offset + 3U);                           // Talkgroup
        SET_UINT24(entry.suid.netId, buffer, offset + 6U);                          // WACN ID
        SET_UINT16(entry.suid.sysId, buffer, offset + 9U);                          // System ID
    }
    else {
        SET_UINT24(entry.suid.netId, buffer, offset + 3U);                          // WACN ID
        SET_UINT16(entry.suid.sysId, buffer, offset + 6U);                          // System ID
    }
}

/* Reads and range-checks one SUID announcement entry. */

bool P25Roaming::readAnnouncementEntry(bool withTalkgroup, const uint8_t* buffer, uint32_t offset, SuidAnnouncement& entry)
{
    const uint32_t unitId = GET_UINT24(buffer, offset);
    uint32_t talkgroup = 0U;
    uint32_t netId = 0U;
    uint32_t sysId = 0U;
    if (withTalkgroup) {
        talkgroup = GET_UINT24(buffer, offset + 3U);
        netId = GET_UINT24(buffer, offset + 6U);
        sysId = GET_UINT16(buffer, offset + 9U);
    }
    else {
        netId = GET_UINT24(buffer, offset + 3U);
        sysId = GET_UINT16(buffer, offset + 6U);
    }

    if (!SUID::validSystem(netId, sysId)) {
        return false;
    }

    entry.suid.netId = netId;
    entry.suid.sysId = sysId;
    entry.suid.unitId = unitId;
    entry.talkgroup = talkgroup;
    return true;
}

/* Checks a SERVING_REG_RSP access value. */

bool P25Roaming::validAccess(uint8_t access)
{
    // 0 none, 1 full or 2 emergency only (BACA 3.8.2.1)
    return access <= RoamAccess::EMERGENCY_ONLY;
}

/* Checks a SERVING_REG_RSP flags octet. */

bool P25Roaming::validFlags(uint8_t flags)
{
    // bit 7 is radio inhibited (BACA 3.8.2.15); bits 6 and 5 state the group call permission (BACA 3.8.2.4)
    return (flags & ~(ROAM_FLAG_RADIO_INHIBITED | ROAM_FLAG_GROUP_CALL_DENIED | ROAM_FLAG_EMERGENCY_GROUP_CALL_DENIED)) == 0U;
}

/* Gives the SERVING_REG_RSP flags bits that state a group call permission. */

uint8_t P25Roaming::groupCallFlags(uint8_t groupCall)
{
    // each bit withdraws one permission, so the default (both) leaves the octet as it was before u-gcall was carried
    if (groupCall > RoamGroupCall::BOTH) {
        return 0x00U;
    }

    return (uint8_t)((((groupCall & RoamGroupCall::NON_EMERGENCY) == 0U) ? ROAM_FLAG_GROUP_CALL_DENIED : 0x00U) |
        (((groupCall & RoamGroupCall::EMERGENCY) == 0U) ? ROAM_FLAG_EMERGENCY_GROUP_CALL_DENIED : 0x00U));
}

/* Reads the group call permission a SERVING_REG_RSP flags octet states. */

uint8_t P25Roaming::groupCallPermission(uint8_t flags)
{
    return (uint8_t)((((flags & ROAM_FLAG_GROUP_CALL_DENIED) == 0U) ? RoamGroupCall::NON_EMERGENCY : 0U) |
        (((flags & ROAM_FLAG_EMERGENCY_GROUP_CALL_DENIED) == 0U) ? RoamGroupCall::EMERGENCY : 0U));
}

/* Tests whether a group call permission allows a group call of the given kind. */

bool P25Roaming::groupCallPermitted(uint8_t groupCall, bool emergency)
{
    return (groupCall & (emergency ? RoamGroupCall::EMERGENCY : RoamGroupCall::NON_EMERGENCY)) != 0U;
}
