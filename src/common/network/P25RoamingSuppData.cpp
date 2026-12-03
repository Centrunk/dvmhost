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
#include "network/P25RoamingSuppData.h"
#include "network/RTPFNEHeader.h"

using namespace network;
using namespace network::roaming;

#include <cstring>

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

/** @brief Byte offset of the parameter length of an SD_REQ, SD_RSP or SD_SRSP. */
const uint32_t SD_PARAM_LEN_OFFSET = 48U;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Gets whether a ROAMING sub-function lies in the supplementary data range. */

bool RoamingSuppData::isSuppDataSubFunc(uint8_t subFunc)
{
    return subFunc >= ROAM_SD_SUBFUNC_FIRST && subFunc <= ROAM_SD_SUBFUNC_LAST;
}

/* Gets whether a received ROAMING message belongs to supplementary data. */

bool RoamingSuppData::isSuppDataMessage(uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    if (isSuppDataSubFunc(subFunc)) {
        return true;
    }

    // a general response names the rejected request sub-function in byte 6
    return subFunc == NET_SUBFUNC::ROAM_GEN_RSP && data != nullptr && length == MSG_ROAM_GEN_RSP_LEN && isSuppDataSubFunc(data[6U]);
}

/* Gets whether a sub-function is SD_REQ, SD_RSP or SD_SRSP. */

bool RoamingSuppData::isTransaction(uint8_t subFunc)
{
    return subFunc == NET_SUBFUNC::ROAM_SD_REQ || subFunc == NET_SUBFUNC::ROAM_SD_RSP || subFunc == NET_SUBFUNC::ROAM_SD_SRSP;
}

/* Gets whether a sub-function is a Group SD interest registration message. */

bool RoamingSuppData::isInterest(uint8_t subFunc)
{
    return interestLength(subFunc) != 0U;
}

/* Gets the exact length of a Group SD interest registration message. */

uint32_t RoamingSuppData::interestLength(uint8_t subFunc)
{
    switch (subFunc) {
    case NET_SUBFUNC::ROAM_SD_INTEREST_REG:
    case NET_SUBFUNC::ROAM_SD_INTEREST_DEREG:
        return MSG_ROAM_SD_INTEREST_LEN;
    case NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP:
        return MSG_ROAM_SD_INTEREST_REG_RSP_LEN;
    case NET_SUBFUNC::ROAM_SD_INTEREST_DEREG_RSP:
        return MSG_ROAM_SD_INTEREST_DEREG_RSP_LEN;
    default:
        return 0U;
    }
}

/* Encodes an SD_REQ, SD_RSP or SD_SRSP. */

uint32_t RoamingSuppData::encode(const SuppDataMessage& msg, uint8_t* buffer, uint32_t bufferLen)
{
    if (buffer == nullptr || !isTransaction(msg.subFunc) || msg.paramLen > ROAM_SD_MAX_PARAMS || !validate(msg)) {
        return 0U;
    }

    const uint32_t length = MSG_ROAM_SD_FIXED_LEN + msg.paramLen;
    if (bufferLen < length) {
        return 0U;
    }

    ::memset(buffer, 0x00U, length);

    buffer[0U] = msg.version;                                                       // Version
    buffer[1U] = msg.hopCount;                                                      // Hop Count
    SET_UINT32(msg.txnId, buffer, 2U);                                              // Transaction ID
    SET_UINT32(msg.tagSeq, buffer, 6U);                                             // SD Tag Sequence
    SET_UINT24(msg.tagRfss.netId, buffer, 10U);                                     // SD Tag RFSS WACN ID
    SET_UINT16(msg.tagRfss.sysId, buffer, 13U);                                     // SD Tag RFSS System ID
    buffer[15U] = msg.tagRfss.rfssId;                                               // SD Tag RFSS ID
    SET_UINT24(msg.source.netId, buffer, 16U);                                      // Source WACN ID
    SET_UINT16(msg.source.sysId, buffer, 19U);                                      // Source System ID
    SET_UINT24(msg.source.unitId, buffer, 21U);                                     // Source Unit ID
    buffer[24U] = msg.groupDest ? ROAM_SD_DEST_GROUP : 0x00U;                       // Destination Flags
    if (msg.groupDest) {
        SET_UINT24(msg.destGroup.netId, buffer, 25U);                               // Destination WACN ID
        SET_UINT16(msg.destGroup.sysId, buffer, 28U);                               // Destination System ID
        SET_UINT16(msg.destGroup.groupId, buffer, 31U);                             // Destination Group ID (byte 30 zero)
    }
    else {
        SET_UINT24(msg.destUnit.netId, buffer, 25U);                                // Destination WACN ID
        SET_UINT16(msg.destUnit.sysId, buffer, 28U);                                // Destination System ID
        SET_UINT24(msg.destUnit.unitId, buffer, 30U);                               // Destination Unit ID
    }
    SET_UINT24(msg.affGroup.netId, buffer, 33U);                                    // Affiliated Group WACN ID
    SET_UINT16(msg.affGroup.sysId, buffer, 36U);                                    // Affiliated Group System ID
    SET_UINT16(msg.affGroup.groupId, buffer, 38U);                                  // Affiliated Group ID
    buffer[40U] = msg.function;                                                     // Function
    buffer[41U] = (msg.subFunc == NET_SUBFUNC::ROAM_SD_REQ) ? msg.targetRole : msg.result; // Target Role / Result
    SET_UINT24(msg.serving.netId, buffer, 42U);                                     // Destination Serving RFSS WACN ID
    SET_UINT16(msg.serving.sysId, buffer, 45U);                                     // Destination Serving RFSS System ID
    buffer[47U] = msg.serving.rfssId;                                               // Destination Serving RFSS ID
    buffer[SD_PARAM_LEN_OFFSET] = msg.paramLen;                                     // Parameter Length
    if (msg.paramLen > 0U) {
        ::memcpy(buffer + MSG_ROAM_SD_FIXED_LEN, msg.params, msg.paramLen);         // Parameters
    }

    return length;
}

/* Decodes an SD_REQ, SD_RSP or SD_SRSP. */

RoamDecode::E RoamingSuppData::decode(uint8_t subFunc, const uint8_t* data, uint32_t length, SuppDataMessage& msg)
{
    if (!isTransaction(subFunc)) {
        return RoamDecode::UNKNOWN_SUBFUNC;
    }

    // the parameter length is read only once the fixed part is known to be present, and must account for every byte
    if (data == nullptr || length < MSG_ROAM_SD_FIXED_LEN) {
        return RoamDecode::MALFORMED_LENGTH;
    }

    const uint8_t paramLen = data[SD_PARAM_LEN_OFFSET];
    if (paramLen > ROAM_SD_MAX_PARAMS || length != MSG_ROAM_SD_FIXED_LEN + paramLen) {
        return RoamDecode::MALFORMED_LENGTH;
    }

    // decode into a temporary; the caller's message is written only after every check passes
    SuppDataMessage out;
    out.subFunc = subFunc;
    out.version = data[0U];
    out.hopCount = data[1U];
    out.txnId = GET_UINT32(data, 2U);
    if (out.version != ROAM_VERSION) {
        return RoamDecode::BAD_VERSION;
    }

    out.tagSeq = GET_UINT32(data, 6U);
    out.tagRfss.netId = GET_UINT24(data, 10U);
    out.tagRfss.sysId = GET_UINT16(data, 13U);
    out.tagRfss.rfssId = data[15U];
    out.source.netId = GET_UINT24(data, 16U);
    out.source.sysId = GET_UINT16(data, 19U);
    out.source.unitId = GET_UINT24(data, 21U);

    const uint8_t destFlags = data[24U];
    if ((destFlags & ~ROAM_SD_DEST_GROUP) != 0U) {
        return RoamDecode::OUT_OF_RANGE;
    }

    out.groupDest = (destFlags & ROAM_SD_DEST_GROUP) != 0U;
    if (out.groupDest) {
        // a Group ID is 16-bit; the byte above it is reserved
        if (data[30U] != 0x00U) {
            return RoamDecode::OUT_OF_RANGE;
        }

        out.destGroup.netId = GET_UINT24(data, 25U);
        out.destGroup.sysId = GET_UINT16(data, 28U);
        out.destGroup.groupId = GET_UINT16(data, 31U);
    }
    else {
        out.destUnit.netId = GET_UINT24(data, 25U);
        out.destUnit.sysId = GET_UINT16(data, 28U);
        out.destUnit.unitId = GET_UINT24(data, 30U);
    }

    out.affGroup.netId = GET_UINT24(data, 33U);
    out.affGroup.sysId = GET_UINT16(data, 36U);
    out.affGroup.groupId = GET_UINT16(data, 38U);
    out.function = data[40U];
    if (subFunc == NET_SUBFUNC::ROAM_SD_REQ) {
        out.targetRole = data[41U];
    }
    else {
        out.result = data[41U];
    }

    out.serving.netId = GET_UINT24(data, 42U);
    out.serving.sysId = GET_UINT16(data, 45U);
    out.serving.rfssId = data[47U];
    out.paramLen = paramLen;
    if (paramLen > 0U) {
        ::memcpy(out.params, data + MSG_ROAM_SD_FIXED_LEN, paramLen);
    }

    if (!validate(out)) {
        return RoamDecode::OUT_OF_RANGE;
    }

    msg = out;
    return RoamDecode::OK;
}

/* Encodes a Group SD interest registration message. */

uint32_t RoamingSuppData::encodeInterest(const SuppDataInterestMessage& msg, uint8_t* buffer, uint32_t bufferLen)
{
    const uint32_t length = interestLength(msg.subFunc);
    if (buffer == nullptr || length == 0U || bufferLen < length || !validateInterest(msg)) {
        return 0U;
    }

    ::memset(buffer, 0x00U, length);

    buffer[0U] = msg.version;                                                       // Version
    buffer[1U] = msg.hopCount;                                                      // Hop Count
    SET_UINT32(msg.txnId, buffer, 2U);                                              // Transaction ID
    SET_UINT24(msg.sgid.netId, buffer, 6U);                                         // Group WACN ID
    SET_UINT16(msg.sgid.sysId, buffer, 9U);                                         // Group System ID
    SET_UINT16(msg.sgid.groupId, buffer, 11U);                                      // Group ID
    SET_UINT24(msg.serving.netId, buffer, 13U);                                     // Serving RFSS WACN ID
    SET_UINT16(msg.serving.sysId, buffer, 16U);                                     // Serving RFSS System ID
    buffer[18U] = msg.serving.rfssId;                                               // Serving RFSS ID

    if (msg.subFunc == NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP) {
        buffer[19U] = msg.result;                                                   // Result
        SET_UINT32(msg.expires, buffer, 20U);                                       // Expires
    }
    else if (msg.subFunc == NET_SUBFUNC::ROAM_SD_INTEREST_DEREG_RSP) {
        buffer[19U] = msg.result;                                                   // Result
    }

    return length;
}

/* Decodes a Group SD interest registration message. */

RoamDecode::E RoamingSuppData::decodeInterest(uint8_t subFunc, const uint8_t* data, uint32_t length, SuppDataInterestMessage& msg)
{
    const uint32_t expected = interestLength(subFunc);
    if (expected == 0U) {
        return RoamDecode::UNKNOWN_SUBFUNC;
    }

    if (data == nullptr || length != expected) {
        return RoamDecode::MALFORMED_LENGTH;
    }

    SuppDataInterestMessage out;
    out.subFunc = subFunc;
    out.version = data[0U];
    out.hopCount = data[1U];
    out.txnId = GET_UINT32(data, 2U);
    if (out.version != ROAM_VERSION) {
        return RoamDecode::BAD_VERSION;
    }

    out.sgid.netId = GET_UINT24(data, 6U);
    out.sgid.sysId = GET_UINT16(data, 9U);
    out.sgid.groupId = GET_UINT16(data, 11U);
    out.serving.netId = GET_UINT24(data, 13U);
    out.serving.sysId = GET_UINT16(data, 16U);
    out.serving.rfssId = data[18U];

    if (subFunc == NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP) {
        out.result = data[19U];
        out.expires = GET_UINT32(data, 20U);
    }
    else if (subFunc == NET_SUBFUNC::ROAM_SD_INTEREST_DEREG_RSP) {
        out.result = data[19U];
    }

    if (!validateInterest(out)) {
        return RoamDecode::OUT_OF_RANGE;
    }

    msg = out;
    return RoamDecode::OK;
}

/* Checks whether a function code is a defined supplementary data function. */

bool RoamingSuppData::isKnownFunction(uint8_t function)
{
    return function >= SuppDataFunction::EMERG_ALARM && function <= SuppDataFunction::INDIV_REGROUP_CANCEL;
}

/* Checks whether a result code is a defined supplementary data result. */

bool RoamingSuppData::isKnownResult(uint8_t result)
{
    switch (result) {
    case SuppDataResult::SUCCESS:
    case SuppDataResult::SDE_CALLING_INHIBITED:
    case SuppDataResult::SDE_CALLING_NR:
    case SuppDataResult::SDE_CALLED_NR:
    case SuppDataResult::SDE_CALLING_NOT_AUTH:
    case SuppDataResult::SDE_CALLED_NOT_AUTH:
    case SuppDataResult::SDE_CALLED_INHIBITED:
    case SuppDataResult::SDE_CALLING_UNKNOWN:
    case SuppDataResult::SDE_CALLED_UNKNOWN:
    case SuppDataResult::SDE_HOME_RFSS_UNKNOWN:
    case SuppDataResult::SDE_GROUP_UNKNOWN:
    case SuppDataResult::SDE_SU_NR_AT_SERVING:
    case SuppDataResult::SDE_REQUEST_UNKNOWN:
    case SuppDataResult::SDE_OBSOLETE_UNKNOWN_ROLE:
    case SuppDataResult::SDE_OBSOLETE_GROUP_UNKNOWN:
    case SuppDataResult::SDE_OBSOLETE_CALLED_UNKNOWN:
    case SuppDataResult::SDE_NULL_TARGET:
    case SuppDataResult::SDE_TRANSPORT_FAILURE:
    case SuppDataResult::SDE_PREVIOUS_RESPONDER:
    case SuppDataResult::SDE_RESPONSE_TIMEOUT:
    case SuppDataResult::SDE_UNSUCCESSFUL_FWD:
    case SuppDataResult::SDE_DOWNSTREAM_TIMEOUT:
        return true;
    default:
        return false;
    }
}

/* Checks whether a result travels inside an SD response. */

bool RoamingSuppData::isResponseResult(uint8_t result)
{
    return result == SuppDataResult::SUCCESS || result == SuppDataResult::SDE_RESPONSE_TIMEOUT ||
        result == SuppDataResult::SDE_UNSUCCESSFUL_FWD;
}

/* Checks whether a function may be addressed to a group. */

bool RoamingSuppData::groupAddressable(uint8_t function)
{
    switch (function) {
    case SuppDataFunction::EMERG_ALARM:
    case SuppDataFunction::EMERG_ALARM_CANCEL:
    case SuppDataFunction::GROUP_EMERG_CANCEL:
    case SuppDataFunction::SHORT_MESSAGE:
    case SuppDataFunction::STATUS_UPDATE:
        return true;
    default:
        return false;
    }
}

/* Checks whether a function may be addressed to a unit. */

bool RoamingSuppData::unitAddressable(uint8_t function)
{
    switch (function) {
    case SuppDataFunction::EMERG_ALARM:
    case SuppDataFunction::EMERG_ALARM_CANCEL:
    case SuppDataFunction::GROUP_EMERG_CANCEL:
        return false;
    default:
        return isKnownFunction(function);
    }
}

/* Checks the number of parameter octets of a request. */

bool RoamingSuppData::requestParamsValid(uint8_t function, uint8_t length)
{
    switch (function) {
    case SuppDataFunction::EMERG_ALARM:
        // none (BACD-B), or Special Information 1 and 2 (B-1 Table 3); a request without them stays valid
        return length == 0U || length == 2U;
    case SuppDataFunction::SHORT_MESSAGE:
    case SuppDataFunction::STATUS_UPDATE:
        return length == 2U;
    case SuppDataFunction::RADIO_UNIT_MONITOR:
        // basic (legacy 1 octet, or 2 octets) or enhanced (11 octets, Table 10)
        return length == 1U || length == 2U || length == ROAM_SD_MAX_PARAMS;
    case SuppDataFunction::INDIV_REGROUP:
        // fully qualified dynamic talkgroup (B-2 Table 9)
        return length == 6U;
    default:
        return isKnownFunction(function) && length == 0U;
    }
}

/* Checks the number of parameter octets of a successful response. */

bool RoamingSuppData::responseParamsValid(uint8_t function, uint8_t length)
{
    switch (function) {
    case SuppDataFunction::STATUS_QUERY:
        return length == 2U;
    case SuppDataFunction::INDIV_REGROUP:
        return length == 6U;
    default:
        return isKnownFunction(function) && length == 0U;
    }
}

/* Gets the BACD name of a function for logs. */

const char* RoamingSuppData::functionName(uint8_t function)
{
    switch (function) {
    case SuppDataFunction::EMERG_ALARM:
        return "e-alarm";
    case SuppDataFunction::EMERG_ALARM_CANCEL:
        return "e-acan";
    case SuppDataFunction::GROUP_EMERG_CANCEL:
        return "e-gcan";
    case SuppDataFunction::CALL_ALERT:
        return "c-alert";
    case SuppDataFunction::SHORT_MESSAGE:
        return "msg";
    case SuppDataFunction::STATUS_QUERY:
        return "s-qry";
    case SuppDataFunction::STATUS_UPDATE:
        return "s-up";
    case SuppDataFunction::RADIO_UNIT_MONITOR:
        return "r-um";
    case SuppDataFunction::RADIO_CHECK:
        return "r-chk";
    case SuppDataFunction::RADIO_DETACH:
        return "r-det";
    case SuppDataFunction::RADIO_INHIBIT:
        return "r-inh";
    case SuppDataFunction::RADIO_UNINHIBIT:
        return "r-uinh";
    case SuppDataFunction::INDIV_REGROUP:
        return "i-rgrp";
    case SuppDataFunction::INDIV_REGROUP_CANCEL:
        return "i-rcan";
    default:
        return "unknown";
    }
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Checks the fields of an SD_REQ, SD_RSP or SD_SRSP against their ranges. */

bool RoamingSuppData::validate(const SuppDataMessage& msg)
{
    // every message names its calling serving RFSS, its source and its destination by assigned identities (BACD 1.3)
    if (!SUID::validIdentity(msg.tagRfss.netId, msg.tagRfss.sysId) || !validParty(msg.source) || !isKnownFunction(msg.function) ||
        msg.paramLen > ROAM_SD_MAX_PARAMS) {
        return false;
    }

    if (msg.groupDest ? !validGroup(msg.destGroup) : !validParty(msg.destUnit)) {
        return false;
    }

    // the affiliated group is a fully qualified SGID, or zero when the source is not affiliated (BACD 3.9.5)
    if (!isZero(msg.affGroup) && !validGroup(msg.affGroup)) {
        return false;
    }

    if (msg.groupDest ? !groupAddressable(msg.function) : !unitAddressable(msg.function)) {
        return false;
    }

    if (msg.subFunc == NET_SUBFUNC::ROAM_SD_REQ) {
        if (msg.targetRole > SuppDataRole::CALLED_SERVING || !requestParamsValid(msg.function, msg.paramLen)) {
            return false;
        }

        return isZero(msg.serving) || SUID::validIdentity(msg.serving.netId, msg.serving.sysId);
    }

    // a response names no destination serving RFSS; only a success carries response parameters
    if (!isKnownResult(msg.result) || !isZero(msg.serving)) {
        return false;
    }

    return (msg.result == SuppDataResult::SUCCESS) ? responseParamsValid(msg.function, msg.paramLen) : (msg.paramLen == 0U);
}

/* Checks the fields of a Group SD interest registration message against their ranges. */

bool RoamingSuppData::validateInterest(const SuppDataInterestMessage& msg)
{
    if (!validGroup(msg.sgid) || !SUID::validIdentity(msg.serving.netId, msg.serving.sysId)) {
        return false;
    }

    switch (msg.subFunc) {
    case NET_SUBFUNC::ROAM_SD_INTEREST_REG:
    case NET_SUBFUNC::ROAM_SD_INTEREST_DEREG:
        return true;
    case NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP:
        // a success states the lifetime; a failure carries none
        if (msg.result == SuppDataInterestResult::SUCCESS) {
            return msg.expires != 0U;
        }
        return msg.expires == 0U && (msg.result == SuppDataInterestResult::GEN_PROC_UNSUPPORTED ||
            msg.result == SuppDataInterestResult::MME_OBJECT_UNKNOWN || msg.result == SuppDataInterestResult::MME_OBJECT_REG_DISALLOWED);
    case NET_SUBFUNC::ROAM_SD_INTEREST_DEREG_RSP:
        return msg.result == SuppDataInterestResult::SUCCESS || msg.result == SuppDataInterestResult::GEN_PROC_UNSUPPORTED ||
            msg.result == SuppDataInterestResult::MME_OBJ_NOT_REG_AT_SERV;
    default:
        return false;
    }
}

/* Checks that a SUID names an assigned system and a nonzero Unit ID. */

bool RoamingSuppData::validParty(const SUID& suid)
{
    return suid.valid() && suid.unitId != 0U && SUID::validIdentity(suid.netId, suid.sysId);
}

/* Checks that an SGID names an assigned system and a nonzero Group ID. */

bool RoamingSuppData::validGroup(const SGID& sgid)
{
    return sgid.valid() && sgid.groupId != 0U && SUID::validIdentity(sgid.netId, sgid.sysId);
}

/* Checks whether an RFSS identity is all zero. */

bool RoamingSuppData::isZero(const RfssIdentity& rfss)
{
    return rfss.netId == 0U && rfss.sysId == 0U && rfss.rfssId == 0U;
}

/* Checks whether an SGID is all zero. */

bool RoamingSuppData::isZero(const SGID& sgid)
{
    return sgid.netId == 0U && sgid.sysId == 0U && sgid.groupId == 0U;
}
