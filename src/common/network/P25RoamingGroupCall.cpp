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
#include "network/P25RoamingGroupCall.h"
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
const uint8_t GRP_RESULT_FLAGS_DEFINED = ROAM_GRP_CALL_FLAG_RF_AVAILABLE | ROAM_GRP_CALL_FLAG_PROTECTED;
/** @brief Service option bits that are defined for group voice (E, P and the priority level); the duplex, mode and
 *  reserved bits must be zero. */
const uint8_t GRP_SVC_DEFINED = ROAM_GRP_SVC_EMERGENCY | ROAM_GRP_SVC_PROTECTED | ROAM_GRP_SVC_PRIORITY_MASK;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Gets whether a ROAMING sub-function lies in the group call range. */

bool RoamingGroupCall::isGroupCallSubFunc(uint8_t subFunc)
{
    return subFunc >= ROAM_GRP_CALL_SUBFUNC_FIRST && subFunc <= ROAM_GRP_CALL_SUBFUNC_LAST;
}

/* Gets whether a received ROAMING message belongs to group call control. */

bool RoamingGroupCall::isGroupCallMessage(uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    if (isGroupCallSubFunc(subFunc)) {
        return true;
    }

    // a general response names the rejected request sub-function in byte 6
    return subFunc == NET_SUBFUNC::ROAM_GEN_RSP && data != nullptr && length == MSG_ROAM_GEN_RSP_LEN && isGroupCallSubFunc(data[6U]);
}

/* Gets the exact length of a group call message. */

uint32_t RoamingGroupCall::messageLength(uint8_t subFunc)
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
    case NET_SUBFUNC::ROAM_GRP_PTT_WAIT:
        return MSG_ROAM_GRP_PTT_WAIT_LEN;
    case NET_SUBFUNC::ROAM_GRP_CALL_RELEASE:
        return MSG_ROAM_GRP_CALL_RELEASE_LEN;
    default:
        return 0U;
    }
}

/* Encodes a group call message. */

uint32_t RoamingGroupCall::encode(const GroupCallMessage& msg, uint8_t* buffer, uint32_t bufferLen)
{
    const uint32_t length = messageLength(msg.subFunc);
    if (buffer == nullptr || length == 0U || bufferLen < length || !validate(msg)) {
        return 0U;
    }

    ::memset(buffer, 0x00U, length);

    buffer[0U] = msg.version;                                                       // Version
    buffer[1U] = msg.hopCount;                                                      // Hop Count
    SET_UINT32(msg.segmentId, buffer, 2U);                                          // Segment ID
    SET_UINT32(msg.callId, buffer, 6U);                                             // Call ID
    SET_UINT24(msg.sgid.netId, buffer, 10U);                                        // SGID WACN ID
    SET_UINT16(msg.sgid.sysId, buffer, 13U);                                        // SGID System ID
    SET_UINT16(msg.sgid.groupId, buffer, 15U);                                      // SGID Group ID
    SET_UINT24(msg.serving.netId, buffer, 17U);                                     // Serving RFSS WACN ID
    SET_UINT16(msg.serving.sysId, buffer, 20U);                                     // Serving RFSS System ID
    buffer[22U] = msg.serving.rfssId;                                               // Serving RFSS ID

    switch (msg.subFunc) {
    case NET_SUBFUNC::ROAM_GRP_CALL_SETUP:
    case NET_SUBFUNC::ROAM_GRP_CALL_RESULT:
    {
        SET_UINT24(msg.origin.netId, buffer, 23U);                                  // Originating RFSS WACN ID
        SET_UINT16(msg.origin.sysId, buffer, 26U);                                  // Originating RFSS System ID
        buffer[28U] = msg.origin.rfssId;                                            // Originating RFSS ID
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
        SET_UINT24(msg.talker.netId, buffer, 23U);                                  // Talker WACN ID
        SET_UINT16(msg.talker.sysId, buffer, 26U);                                  // Talker System ID
        SET_UINT24(msg.talker.unitId, buffer, 28U);                                 // Talker Unit ID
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
        buffer[23U] = msg.scope;                                                    // Scope
        buffer[24U] = msg.reason;                                                   // Reason
        break;
    default:
        break;
    }

    return length;
}

/* Decodes a group call message. */

RoamDecode::E RoamingGroupCall::decode(uint8_t subFunc, const uint8_t* data, uint32_t length, GroupCallMessage& msg)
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
    if (out.version != ROAM_VERSION) {
        return RoamDecode::BAD_VERSION;
    }

    out.callId = GET_UINT32(data, 6U);
    out.sgid.netId = GET_UINT24(data, 10U);
    out.sgid.sysId = GET_UINT16(data, 13U);
    out.sgid.groupId = GET_UINT16(data, 15U);
    out.serving.netId = GET_UINT24(data, 17U);
    out.serving.sysId = GET_UINT16(data, 20U);
    out.serving.rfssId = data[22U];

    switch (subFunc) {
    case NET_SUBFUNC::ROAM_GRP_CALL_SETUP:
    case NET_SUBFUNC::ROAM_GRP_CALL_RESULT:
        out.origin.netId = GET_UINT24(data, 23U);
        out.origin.sysId = GET_UINT16(data, 26U);
        out.origin.rfssId = data[28U];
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
        out.talker.netId = GET_UINT24(data, 23U);
        out.talker.sysId = GET_UINT16(data, 26U);
        out.talker.unitId = GET_UINT24(data, 28U);
        out.streamId = GET_UINT32(data, 31U);
        if (subFunc == NET_SUBFUNC::ROAM_GRP_PTT_REQUEST || subFunc == NET_SUBFUNC::ROAM_GRP_PTT_START) {
            out.serviceOptions = data[35U];
        }
        else if (subFunc == NET_SUBFUNC::ROAM_GRP_PTT_DENY) {
            out.reason = data[35U];
        }
        break;
    case NET_SUBFUNC::ROAM_GRP_CALL_RELEASE:
        out.scope = data[23U];
        out.reason = data[24U];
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

bool RoamingGroupCall::isKnownResult(uint8_t result)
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

bool RoamingGroupCall::validate(const GroupCallMessage& msg)
{
    // every message names its call, its group and the serving RFSS of its segment by assigned identities (BACA
    //  Table 6); segment ID and call ID zero are never assigned
    if (msg.segmentId == 0U || msg.callId == 0U || !msg.sgid.valid() || msg.sgid.groupId == 0U ||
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
        return validTalker(msg.talker) && msg.streamId != 0U && (msg.serviceOptions & ~GRP_SVC_DEFINED) == 0U;
    case NET_SUBFUNC::ROAM_GRP_PTT_GRANT:
    case NET_SUBFUNC::ROAM_GRP_PTT_WAIT:
        return validTalker(msg.talker) && msg.streamId != 0U;
    case NET_SUBFUNC::ROAM_GRP_PTT_DENY:
        return validTalker(msg.talker) && msg.streamId != 0U && msg.reason >= GroupPttDeny::BUSY &&
            msg.reason <= GroupPttDeny::PREEMPTED;
    case NET_SUBFUNC::ROAM_GRP_PTT_START:
        // the talker is the full SUID, or all zero when unknown (BACA 4.3.4)
        return (zeroTalker || validTalker(msg.talker)) && msg.streamId != 0U && (msg.serviceOptions & ~GRP_SVC_DEFINED) == 0U;
    case NET_SUBFUNC::ROAM_GRP_PTT_END:
        return (zeroTalker || validTalker(msg.talker)) && msg.streamId != 0U;
    case NET_SUBFUNC::ROAM_GRP_CALL_RELEASE:
        return msg.scope <= GroupReleaseScope::CALL && msg.reason <= GroupReleaseReason::NO_MEMBERS;
    default:
        return false;
    }
}

/* Checks that a SUID names an assigned system and fits its field widths. */

bool RoamingGroupCall::validTalker(const SUID& suid)
{
    return suid.valid() && suid.unitId != 0U && SUID::validIdentity(suid.netId, suid.sysId);
}
