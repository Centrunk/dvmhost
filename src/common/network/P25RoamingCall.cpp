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
#include "network/P25RoamingCall.h"
#include "network/RTPFNEHeader.h"

using namespace network;
using namespace network::roaming;

#include <cstring>

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

/** @brief CALL_SETUP flag bits that are defined; the others must be zero. */
const uint8_t SETUP_FLAGS_DEFINED = ROAM_CALL_FLAG_DIRECT | ROAM_CALL_FLAG_FULL_DUPLEX | ROAM_CALL_FLAG_PROTECTED |
    ROAM_CALL_FLAG_EMERGENCY | ROAM_CALL_FLAG_IN_CALL_ROAMING;
/** @brief CALL_RESULT flag bits that are defined; the others must be zero. */
const uint8_t RESULT_FLAGS_DEFINED = ROAM_CALL_FLAG_RF_AVAILABLE | ROAM_CALL_FLAG_FULL_DUPLEX | ROAM_CALL_FLAG_PROTECTED;
/** @brief CALL_CONFIRM flag bits that are defined; the others must be zero. */
const uint8_t CONFIRM_FLAGS_DEFINED = ROAM_CALL_FLAG_RF_AVAILABLE;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Gets whether a ROAMING sub-function lies in the call control range. */

bool RoamingCall::isCallSubFunc(uint8_t subFunc)
{
    return subFunc >= ROAM_CALL_SUBFUNC_FIRST && subFunc <= ROAM_CALL_SUBFUNC_LAST;
}

/* Gets whether a received ROAMING message belongs to call control. */

bool RoamingCall::isCallMessage(uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    if (isCallSubFunc(subFunc)) {
        return true;
    }

    // a general response names the rejected request sub-function in byte 6
    return subFunc == NET_SUBFUNC::ROAM_GEN_RSP && data != nullptr && length == MSG_ROAM_GEN_RSP_LEN && isCallSubFunc(data[6U]);
}

/* Gets the exact length of a call control message. */

uint32_t RoamingCall::messageLength(uint8_t subFunc)
{
    switch (subFunc) {
    case NET_SUBFUNC::ROAM_CALL_SETUP:
        return MSG_ROAM_CALL_SETUP_LEN;
    case NET_SUBFUNC::ROAM_CALL_PROGRESS:
        return MSG_ROAM_CALL_PROGRESS_LEN;
    case NET_SUBFUNC::ROAM_CALL_RESULT:
        return MSG_ROAM_CALL_RESULT_LEN;
    case NET_SUBFUNC::ROAM_CALL_CONFIRM:
        return MSG_ROAM_CALL_CONFIRM_LEN;
    case NET_SUBFUNC::ROAM_CALL_RELEASE:
        return MSG_ROAM_CALL_RELEASE_LEN;
    default:
        return 0U;
    }
}

/* Encodes a call control message. */

uint32_t RoamingCall::encode(const CallMessage& msg, uint8_t* buffer, uint32_t bufferLen)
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
    SET_UINT24(msg.origin.netId, buffer, 10U);                                      // Originating RFSS WACN ID
    SET_UINT16(msg.origin.sysId, buffer, 13U);                                      // Originating RFSS System ID
    buffer[15U] = msg.origin.rfssId;                                                // Originating RFSS ID
    SET_UINT24(msg.calling.netId, buffer, 16U);                                     // Calling WACN ID
    SET_UINT16(msg.calling.sysId, buffer, 19U);                                     // Calling System ID
    SET_UINT24(msg.calling.unitId, buffer, 21U);                                    // Calling Unit ID
    SET_UINT24(msg.called.netId, buffer, 24U);                                      // Called WACN ID
    SET_UINT16(msg.called.sysId, buffer, 27U);                                      // Called System ID
    SET_UINT24(msg.called.unitId, buffer, 29U);                                     // Called Unit ID

    switch (msg.subFunc) {
    case NET_SUBFUNC::ROAM_CALL_SETUP:
        buffer[32U] = msg.targetRole;                                               // Target Role
        buffer[33U] = msg.flags;                                                    // Flags
        buffer[34U] = msg.priority;                                                 // Priority
        buffer[35U] = msg.serviceOptions;                                           // Service Options
        buffer[36U] = msg.initialTx;                                                // Initial Transmitter
        break;
    case NET_SUBFUNC::ROAM_CALL_PROGRESS:
        buffer[32U] = msg.progress;                                                 // Progress
        break;
    case NET_SUBFUNC::ROAM_CALL_RESULT:
        buffer[32U] = msg.result;                                                   // Result
        buffer[33U] = msg.flags;                                                    // Flags
        buffer[34U] = msg.initialTx;                                                // Initial Transmitter
        break;
    case NET_SUBFUNC::ROAM_CALL_CONFIRM:
        buffer[32U] = msg.flags;                                                    // Flags
        break;
    case NET_SUBFUNC::ROAM_CALL_RELEASE:
        buffer[32U] = msg.direction;                                                // Direction
        buffer[33U] = msg.reason;                                                   // Reason
        break;
    default:
        break;
    }

    return length;
}

/* Decodes a call control message. */

RoamDecode::E RoamingCall::decode(uint8_t subFunc, const uint8_t* data, uint32_t length, CallMessage& msg)
{
    const uint32_t expected = messageLength(subFunc);
    if (expected == 0U) {
        return RoamDecode::UNKNOWN_SUBFUNC;
    }

    if (data == nullptr || length != expected) {
        return RoamDecode::MALFORMED_LENGTH;
    }

    // decode into a temporary; the caller's message is written only after every check passes
    CallMessage out;
    out.subFunc = subFunc;
    out.version = data[0U];
    out.hopCount = data[1U];
    out.segmentId = GET_UINT32(data, 2U);
    if (out.version != ROAM_VERSION) {
        return RoamDecode::BAD_VERSION;
    }

    out.callId = GET_UINT32(data, 6U);
    out.origin.netId = GET_UINT24(data, 10U);
    out.origin.sysId = GET_UINT16(data, 13U);
    out.origin.rfssId = data[15U];
    out.calling.netId = GET_UINT24(data, 16U);
    out.calling.sysId = GET_UINT16(data, 19U);
    out.calling.unitId = GET_UINT24(data, 21U);
    out.called.netId = GET_UINT24(data, 24U);
    out.called.sysId = GET_UINT16(data, 27U);
    out.called.unitId = GET_UINT24(data, 29U);

    switch (subFunc) {
    case NET_SUBFUNC::ROAM_CALL_SETUP:
        out.targetRole = data[32U];
        out.flags = data[33U];
        out.priority = data[34U];
        out.serviceOptions = data[35U];
        out.initialTx = data[36U];
        break;
    case NET_SUBFUNC::ROAM_CALL_PROGRESS:
        out.progress = data[32U];
        break;
    case NET_SUBFUNC::ROAM_CALL_RESULT:
        out.result = data[32U];
        out.flags = data[33U];
        out.initialTx = data[34U];
        break;
    case NET_SUBFUNC::ROAM_CALL_CONFIRM:
        out.flags = data[32U];
        break;
    case NET_SUBFUNC::ROAM_CALL_RELEASE:
        out.direction = data[32U];
        out.reason = data[33U];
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

/* Checks whether a result code is a defined SU-to-SU call result. */

bool RoamingCall::isKnownResult(uint8_t result)
{
    switch (result) {
    case CallResult::SUCCESS:
    case CallResult::VCE_NO_RTP:
    case CallResult::VCE_NO_RF:
    case CallResult::VCE_VOCODER_MODES_UNACCEPTED:
    case CallResult::VCE_CALLING_SU_INHIBITED:
    case CallResult::VCE_CALLING_SU_NOT_REG:
    case CallResult::VCE_CALLED_SU_NOT_REG:
    case CallResult::VCE_CALLING_SU_NOT_AUTHOR:
    case CallResult::VCE_CALLED_SU_NOT_AUTHOR:
    case CallResult::GEN_PROC_UNSUPPORTED:
    case CallResult::VCE_CALLED_SU_INHIBITED:
    case CallResult::VCE_CALLING_SU_UNKNOWN:
    case CallResult::VCE_CALLED_SU_UNKNOWN:
    case CallResult::VCE_CALLED_HOME_UNKNOWN:
    case CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV:
    case CallResult::VCE_COLLIDING_CALL:
    case CallResult::VCE_CALLED_SU_BUSY:
    case CallResult::VCE_CALLED_SU_REFUSE_CALL:
    case CallResult::VCE_CANNOT_PROTECT_AUDIO:
    case CallResult::VCE_CANNOT_UNPROTECT_AUDIO:
        return true;
    default:
        // VCE_NO_RF_AT_CALLED_SERV is provisional and travels as CALL_PROGRESS, never as a final result
        return false;
    }
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Checks the fields of a message against their ranges. */

bool RoamingCall::validate(const CallMessage& msg)
{
    // every call names its parties and its calling serving RFSS by assigned, in-range identities (BACA Table 6)
    if (!validParty(msg.calling) || !validParty(msg.called) || !SUID::validIdentity(msg.origin.netId, msg.origin.sysId)) {
        return false;
    }

    switch (msg.subFunc) {
    case NET_SUBFUNC::ROAM_CALL_SETUP:
        return msg.targetRole <= CallRole::CALLED_SERVING && (msg.flags & ~SETUP_FLAGS_DEFINED) == 0U &&
            msg.priority <= ROAM_CALL_MAX_PRIORITY && msg.initialTx <= CallInitialTx::CALLED;
    case NET_SUBFUNC::ROAM_CALL_PROGRESS:
        return msg.progress == CallProgress::RINGING || msg.progress == CallProgress::NO_RF_AT_CALLED_SERV;
    case NET_SUBFUNC::ROAM_CALL_RESULT:
        // a failure carries no parameters; a success always names the initial transmitter (BACA 6.5.2.3(15c))
        if (!isKnownResult(msg.result) || (msg.flags & ~RESULT_FLAGS_DEFINED) != 0U || msg.initialTx > CallInitialTx::CALLED) {
            return false;
        }
        return (msg.result == CallResult::SUCCESS) ? (msg.initialTx != CallInitialTx::NONE) :
            (msg.flags == 0U && msg.initialTx == CallInitialTx::NONE);
    case NET_SUBFUNC::ROAM_CALL_CONFIRM:
        return (msg.flags & ~CONFIRM_FLAGS_DEFINED) == 0U;
    case NET_SUBFUNC::ROAM_CALL_RELEASE:
        return msg.direction <= CallReleaseDir::TOWARD_CALLING && msg.reason <= CallReleaseReason::ROAMED;
    default:
        return false;
    }
}

/* Checks that a SUID names an assigned system and fits its field widths. */

bool RoamingCall::validParty(const SUID& suid)
{
    return suid.valid() && suid.unitId != 0U && SUID::validIdentity(suid.netId, suid.sysId);
}
