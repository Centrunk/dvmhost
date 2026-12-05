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
#include "network/roaming/P25RoamingGroupCall.h"
#include "network/RTPFNEHeader.h"

using namespace network;
using namespace network::roaming;

#include <cstring>

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

/** @brief GRP_CALL_SETUP flag bits that are defined; the others must be zero. */
const uint8_t GRP_SETUP_FLAGS_DEFINED = ROAM_GRP_CALL_FLAG_CONFIRMED | ROAM_GRP_CALL_FLAG_RF_AVAILABLE;
/** @brief GRP_CALL_RESULT flag bits that are defined; the others must be zero. */
const uint8_t GRP_RESULT_FLAGS_DEFINED = ROAM_GRP_CALL_FLAG_CONFIRMED | ROAM_GRP_CALL_FLAG_RF_AVAILABLE | ROAM_GRP_CALL_FLAG_PROTECTED;
/** @brief GRP_CALL_MODIFY flag bits that are defined (the RF resource state only); the others must be zero. */
const uint8_t GRP_MODIFY_FLAGS_DEFINED = ROAM_GRP_CALL_FLAG_RF_AVAILABLE;
/** @brief GRP_HOST_RF_STATUS flag bits that are defined; the others must be zero. */
const uint8_t GRP_HOST_RF_FLAGS_DEFINED = ROAM_GRP_HOST_RF_AVAILABLE;
/** @brief Service option bits that are defined for group voice (E, P and the priority level); the duplex, mode and
 *  reserved bits must be zero. */
const uint8_t GRP_SVC_DEFINED = ROAM_GRP_SVC_EMERGENCY | ROAM_GRP_SVC_PROTECTED | ROAM_GRP_SVC_PRIORITY_MASK;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Gets whether a ROAMING sub-function lies in the group call range. */

bool P25RoamingGroupCall::isGroupCallSubFunc(uint8_t subFunc)
{
    return subFunc >= ROAM_GRP_CALL_SUBFUNC_FIRST && subFunc <= ROAM_GRP_CALL_SUBFUNC_LAST;
}

/* Gets whether a received ROAMING message belongs to group call control. */

bool P25RoamingGroupCall::isGroupCallMessage(uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    if (isGroupCallSubFunc(subFunc)) {
        return true;
    }

    uint8_t rejected = 0U;
    return P25Roaming::rejectedSubFunc(subFunc, data, length, rejected) && isGroupCallSubFunc(rejected);
}

/* Gets whether a group call sub-function is one exchanged between a site host and its own FNE. */

bool P25RoamingGroupCall::isHostSubFunc(uint8_t subFunc)
{
    return subFunc == NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS || subFunc == NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT;
}

/* Gets the exact length of a group call message. */

uint32_t P25RoamingGroupCall::messageLength(uint8_t subFunc)
{
    switch (subFunc) {
    case NET_SUBFUNC::ROAM_GRP_CALL_SETUP:
        return MSG_ROAM_GRP_CALL_SETUP_LEN;
    case NET_SUBFUNC::ROAM_GRP_CALL_RESULT:
        return MSG_ROAM_GRP_CALL_RESULT_LEN;
    case NET_SUBFUNC::ROAM_GRP_PTT_REQUEST:
        return MSG_ROAM_GRP_PTT_REQUEST_LEN;
    case NET_SUBFUNC::ROAM_GRP_PTT_GRANT:
        return MSG_ROAM_GRP_PTT_GRANT_LEN;
    case NET_SUBFUNC::ROAM_GRP_PTT_START:
        return MSG_ROAM_GRP_PTT_START_LEN;
    case NET_SUBFUNC::ROAM_GRP_PTT_DENY:
        return MSG_ROAM_GRP_PTT_DENY_LEN;
    case NET_SUBFUNC::ROAM_GRP_PTT_END:
        return MSG_ROAM_GRP_PTT_END_LEN;
    case NET_SUBFUNC::ROAM_GRP_CALL_RELEASE:
        return MSG_ROAM_GRP_CALL_RELEASE_LEN;
    case NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK:
        return MSG_ROAM_GRP_CALL_RELEASE_ACK_LEN;
    case NET_SUBFUNC::ROAM_GRP_PTT_WAIT:
        return MSG_ROAM_GRP_PTT_WAIT_LEN;
    case NET_SUBFUNC::ROAM_GRP_CALL_MODIFY:
        return MSG_ROAM_GRP_CALL_MODIFY_LEN;
    case NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK:
        return MSG_ROAM_GRP_CALL_MODIFY_ACK_LEN;
    case NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS:
        return MSG_ROAM_GRP_HOST_RF_STATUS_LEN;
    case NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT:
        return MSG_ROAM_GRP_HOST_FLOOR_WAIT_LEN;
    default:
        return 0U;
    }
}

/* Encodes a group call message. */

uint32_t P25RoamingGroupCall::encode(const GroupCallMessage& msg, uint8_t* buffer, uint32_t bufferLen)
{
    const uint32_t length = messageLength(msg.subFunc);
    if (buffer == nullptr || length == 0U || bufferLen < length || !validate(msg)) {
        return 0U;
    }

    ::memset(buffer, 0x00U, length);

    buffer[0U] = msg.version;                                                       // Version
    buffer[1U] = msg.hopCount;                                                      // Hop Count
    SET_UINT32(msg.segmentId, buffer, 2U);                                          // Segment ID

    // the site host messages carry their own fields after the common header
    if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS) {
        buffer[6U] = msg.flags;                                                     // Flags
        return length;
    }

    if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT) {
        P25Roaming::writeSGID(msg.sgid, buffer, 6U);                                // SGID
        P25Roaming::writeSUID(msg.talker, buffer, 13U);                             // Talker SUID
        return length;
    }

    SET_UINT32(msg.callId, buffer, 6U);                                             // Call ID
    P25Roaming::writeSGID(msg.sgid, buffer, 10U);                                   // SGID
    P25Roaming::writeRfss(msg.serving, buffer, 17U);                                // Serving RFSS

    switch (msg.subFunc) {
    case NET_SUBFUNC::ROAM_GRP_CALL_SETUP:
    case NET_SUBFUNC::ROAM_GRP_CALL_RESULT:
    {
        P25Roaming::writeRfss(msg.origin, buffer, 23U);                             // Originating RFSS
        if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_CALL_SETUP) {
            buffer[29U] = msg.flags;                                                // Flags
            buffer[30U] = msg.serviceOptions;                                       // Service Options
        }
        else {
            buffer[29U] = msg.result;                                               // Result
            buffer[30U] = msg.flags;                                                // Flags
        }
    }
    break;
    case NET_SUBFUNC::ROAM_GRP_PTT_REQUEST:
    case NET_SUBFUNC::ROAM_GRP_PTT_GRANT:
    case NET_SUBFUNC::ROAM_GRP_PTT_START:
    case NET_SUBFUNC::ROAM_GRP_PTT_DENY:
    case NET_SUBFUNC::ROAM_GRP_PTT_END:
    case NET_SUBFUNC::ROAM_GRP_PTT_WAIT:
    {
        P25Roaming::writeSUID(msg.talker, buffer, 23U);                             // Talker SUID
        SET_UINT32(msg.streamId, buffer, 31U);                                      // Stream ID
        if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_PTT_REQUEST || msg.subFunc == NET_SUBFUNC::ROAM_GRP_PTT_START) {
            buffer[35U] = msg.serviceOptions;                                       // Service Options
        }
        else if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_PTT_DENY) {
            buffer[35U] = msg.reason;                                               // Reason
        }
    }
    break;
    case NET_SUBFUNC::ROAM_GRP_CALL_RELEASE:
    case NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK:
        buffer[23U] = msg.scope;                                                    // Scope
        buffer[24U] = msg.reason;                                                   // Reason
        break;
    case NET_SUBFUNC::ROAM_GRP_CALL_MODIFY:
    case NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK:
        P25Roaming::writeRfss(msg.origin, buffer, 23U);                             // Originating RFSS
        buffer[29U] = msg.flags;                                                    // Flags
        SET_UINT16(msg.sequence, buffer, 30U);                                      // Sequence Number
        break;
    default:
        break;
    }

    return length;
}

/* Decodes a group call message. */

RoamDecode::E P25RoamingGroupCall::decode(uint8_t subFunc, const uint8_t* data, uint32_t length, GroupCallMessage& msg)
{
    const uint32_t expected = messageLength(subFunc);
    if (expected == 0U) {
        return RoamDecode::UNKNOWN_SUBFUNC;
    }

    if (data == nullptr || length != expected) {
        return RoamDecode::MALFORMED_LENGTH;
    }

    // decode into a temporary; the caller's message is written only after every check passes
    GroupCallMessage out;
    out.subFunc = subFunc;
    out.version = data[0U];
    out.hopCount = data[1U];
    out.segmentId = GET_UINT32(data, 2U);
    if (!P25Roaming::knownVersion(out.version)) {
        return RoamDecode::BAD_VERSION;
    }

    // the site host messages carry their own fields after the common header
    if (subFunc == NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS || subFunc == NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT) {
        if (subFunc == NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS) {
            out.flags = data[6U];
        }
        else if (!P25Roaming::readSGID(data, 6U, out.sgid) || !P25Roaming::readSUID(data, 13U, out.talker)) {
            return RoamDecode::OUT_OF_RANGE;
        }

        if (!validate(out)) {
            return RoamDecode::OUT_OF_RANGE;
        }

        msg = out;
        return RoamDecode::OK;
    }

    out.callId = GET_UINT32(data, 6U);
    if (!P25Roaming::readSGID(data, 10U, out.sgid) || !P25Roaming::readRfss(data, 17U, out.serving)) {
        return RoamDecode::OUT_OF_RANGE;
    }

    switch (subFunc) {
    case NET_SUBFUNC::ROAM_GRP_CALL_SETUP:
    case NET_SUBFUNC::ROAM_GRP_CALL_RESULT:
        if (!P25Roaming::readRfss(data, 23U, out.origin)) {
            return RoamDecode::OUT_OF_RANGE;
        }
        if (subFunc == NET_SUBFUNC::ROAM_GRP_CALL_SETUP) {
            out.flags = data[29U];
            out.serviceOptions = data[30U];
        }
        else {
            out.result = data[29U];
            out.flags = data[30U];
        }
        break;
    case NET_SUBFUNC::ROAM_GRP_PTT_REQUEST:
    case NET_SUBFUNC::ROAM_GRP_PTT_GRANT:
    case NET_SUBFUNC::ROAM_GRP_PTT_START:
    case NET_SUBFUNC::ROAM_GRP_PTT_DENY:
    case NET_SUBFUNC::ROAM_GRP_PTT_END:
    case NET_SUBFUNC::ROAM_GRP_PTT_WAIT:
        if (!P25Roaming::readSUID(data, 23U, out.talker)) {
            return RoamDecode::OUT_OF_RANGE;
        }
        out.streamId = GET_UINT32(data, 31U);
        if (subFunc == NET_SUBFUNC::ROAM_GRP_PTT_REQUEST || subFunc == NET_SUBFUNC::ROAM_GRP_PTT_START) {
            out.serviceOptions = data[35U];
        }
        else if (subFunc == NET_SUBFUNC::ROAM_GRP_PTT_DENY) {
            // the deny reason is informational: an undefined one still denies the floor
            out.reason = data[35U];
            if (out.reason > GroupPttDeny::PREEMPTED) {
                out.reason = GroupPttDeny::UNSPECIFIED;
            }
        }
        break;
    case NET_SUBFUNC::ROAM_GRP_CALL_RELEASE:
    case NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK:
        // the scope selects what ends and stays strict; the reason is informational, so an undefined one still ends
        //  the segment or call
        out.scope = data[23U];
        out.reason = data[24U];
        if (out.reason > GroupReleaseReason::NO_MEMBERS) {
            out.reason = GroupReleaseReason::NORMAL;
        }
        break;
    case NET_SUBFUNC::ROAM_GRP_CALL_MODIFY:
    case NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK:
        if (!P25Roaming::readRfss(data, 23U, out.origin)) {
            return RoamDecode::OUT_OF_RANGE;
        }
        out.flags = data[29U];
        out.sequence = (uint16_t)GET_UINT16(data, 30U);
        break;
    default:
        break;
    }

    if (!validate(out)) {
        return RoamDecode::OUT_OF_RANGE;
    }

    msg = out;
    return RoamDecode::OK;
}

/* Checks whether a result code is a defined group call result. */

bool P25RoamingGroupCall::isKnownResult(uint8_t result)
{
    switch (result) {
    case GroupCallResult::SUCCESS:
    case GroupCallResult::VCE_NO_RTP:
    case GroupCallResult::VCE_SG_NOT_REG:
    case GroupCallResult::GEN_PROC_UNSUPPORTED:
    case GroupCallResult::VCE_SG_UNKNOWN:
    case GroupCallResult::VCE_COLLIDING_CALL:
    case GroupCallResult::VCE_CANNOT_PROTECT_AUDIO:
    case GroupCallResult::VCE_CANNOT_UNPROTECT_AUDIO:
        return true;
    default:
        return false;
    }
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Checks the fields of a message against their ranges. */

bool P25RoamingGroupCall::validate(const GroupCallMessage& msg)
{
    // the site host messages name no segment: the RF status carries only defined flags, the floor wait a group and a
    //  talker by assigned identities
    if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS) {
        return P25Roaming::knownVersion(msg.version) && (msg.flags & ~GRP_HOST_RF_FLAGS_DEFINED) == 0U;
    }

    if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT) {
        return P25Roaming::knownVersion(msg.version) && msg.sgid.valid() && msg.sgid.groupId != 0U &&
            SUID::validIdentity(msg.sgid.netId, msg.sgid.sysId) && P25Roaming::validParty(msg.talker);
    }

    // every message names its call, its group and the serving RFSS of its segment by assigned identities (BACA
    //  Table 6); segment ID and call ID zero are never assigned
    if (!P25Roaming::knownVersion(msg.version) || msg.segmentId == 0U || msg.callId == 0U || !msg.sgid.valid() || msg.sgid.groupId == 0U ||
        !SUID::validIdentity(msg.sgid.netId, msg.sgid.sysId) || !SUID::validIdentity(msg.serving.netId, msg.serving.sysId)) {
        return false;
    }

    const bool zeroTalker = msg.talker.netId == 0U && msg.talker.sysId == 0U && msg.talker.unitId == 0U;
    switch (msg.subFunc) {
    case NET_SUBFUNC::ROAM_GRP_CALL_SETUP:
        return SUID::validIdentity(msg.origin.netId, msg.origin.sysId) && (msg.flags & ~GRP_SETUP_FLAGS_DEFINED) == 0U &&
            (msg.serviceOptions & ~GRP_SVC_DEFINED) == 0U;
    case NET_SUBFUNC::ROAM_GRP_CALL_RESULT:
        // a failure carries no parameters
        if (!SUID::validIdentity(msg.origin.netId, msg.origin.sysId) || !isKnownResult(msg.result) ||
            (msg.flags & ~GRP_RESULT_FLAGS_DEFINED) != 0U) {
            return false;
        }
        return msg.result == GroupCallResult::SUCCESS || msg.flags == 0U;
    case NET_SUBFUNC::ROAM_GRP_PTT_REQUEST:
        return P25Roaming::validParty(msg.talker) && msg.streamId != 0U && (msg.serviceOptions & ~GRP_SVC_DEFINED) == 0U;
    case NET_SUBFUNC::ROAM_GRP_PTT_GRANT:
    case NET_SUBFUNC::ROAM_GRP_PTT_WAIT:
        return P25Roaming::validParty(msg.talker) && msg.streamId != 0U;
    case NET_SUBFUNC::ROAM_GRP_PTT_DENY:
        return P25Roaming::validParty(msg.talker) && msg.streamId != 0U && msg.reason <= GroupPttDeny::PREEMPTED;
    case NET_SUBFUNC::ROAM_GRP_PTT_START:
        // the talker is the full SUID, or all zero when unknown (BACA 4.3.4)
        return (zeroTalker || P25Roaming::validParty(msg.talker)) && msg.streamId != 0U && (msg.serviceOptions & ~GRP_SVC_DEFINED) == 0U;
    case NET_SUBFUNC::ROAM_GRP_PTT_END:
        return (zeroTalker || P25Roaming::validParty(msg.talker)) && msg.streamId != 0U;
    case NET_SUBFUNC::ROAM_GRP_CALL_RELEASE:
    case NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK:
        return msg.scope <= GroupReleaseScope::CALL && msg.reason <= GroupReleaseReason::NO_MEMBERS;
    case NET_SUBFUNC::ROAM_GRP_CALL_MODIFY:
    case NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK:
        return SUID::validIdentity(msg.origin.netId, msg.origin.sysId) && (msg.flags & ~GRP_MODIFY_FLAGS_DEFINED) == 0U;
    default:
        return false;
    }
}
