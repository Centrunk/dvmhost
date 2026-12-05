// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include <catch2/catch_test_macros.hpp>

#include "common/network/roaming/P25RoamingGroupCall.h"
#include "common/network/RTPFNEHeader.h"
#include "common/json/json.h"

#include <cstring>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    /**
     * @brief Builds a group call message with the common fields every test vector uses.
     * @param subFunc ROAMING sub-function.
     * @returns GroupCallMessage Message.
     */
    GroupCallMessage base(uint8_t subFunc)
    {
        GroupCallMessage msg;
        msg.subFunc = subFunc;
        msg.segmentId = 0x01020304U;
        msg.callId = 0xCA11CA11U;
        msg.sgid = SGID{ 0xDEE00U, 0x911U, 0x0FA1U };
        msg.serving = RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U };
        return msg;
    }

    /**
     * @brief Encodes a message (REQUIREs success).
     * @param msg Message.
     * @returns std::vector<uint8_t> Encoded bytes.
     */
    std::vector<uint8_t> encode(const GroupCallMessage& msg)
    {
        uint8_t buffer[MSG_ROAM_GRP_CALL_MAX_LEN];
        const uint32_t length = P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer));
        REQUIRE(length > 0U);
        return std::vector<uint8_t>(buffer, buffer + length);
    }

    /** @brief Common header and fields of the test vectors: version 1, hop count 8, segment ID $01020304, call ID
     *  $CA11CA11, SGID $DEE00.$911.$0FA1, serving RFSS $DEE00.$13B RFSS $00. */
    const uint8_t COMMON[23U] = {
        0x01U, 0x08U, 0x01U, 0x02U, 0x03U, 0x04U, 0xCAU, 0x11U, 0xCAU, 0x11U,
        0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U,
        0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U
    };

    /**
     * @brief Builds an expected message from the common bytes and a body.
     * @param body Body bytes.
     * @returns std::vector<uint8_t> Expected message.
     */
    std::vector<uint8_t> expected(const std::vector<uint8_t>& body)
    {
        std::vector<uint8_t> bytes(COMMON, COMMON + sizeof(COMMON));
        bytes.insert(bytes.end(), body.begin(), body.end());
        return bytes;
    }
} // namespace

TEST_CASE("Group call codec encodes known-answer vectors", "[p25][network][roaming][grpcall]")
{
    SECTION("Setup") {
        GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_CALL_SETUP);
        msg.origin = RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U };
        msg.flags = ROAM_GRP_CALL_FLAG_CONFIRMED | ROAM_GRP_CALL_FLAG_RF_AVAILABLE;
        msg.serviceOptions = ROAM_GRP_SVC_PROTECTED | 0x05U;
        CHECK(encode(msg) == expected({ 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0xC0U, 0x45U }));
    }

    SECTION("Result_Failure") {
        GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_CALL_RESULT);
        msg.origin = RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U };
        msg.result = GroupCallResult::VCE_SG_NOT_REG;
        CHECK(encode(msg) == expected({ 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x19U, 0x00U }));
    }

    SECTION("Result_Success") {
        GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_CALL_RESULT);
        msg.origin = RfssIdentity{ 0xDEE00U, 0x911U, 0x02U };
        msg.result = GroupCallResult::SUCCESS;
        msg.flags = ROAM_GRP_CALL_FLAG_RF_AVAILABLE | ROAM_GRP_CALL_FLAG_PROTECTED;
        CHECK(encode(msg) == expected({ 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x02U, 0x00U, 0x60U }));
    }

    SECTION("PTT_Request") {
        GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_PTT_REQUEST);
        msg.talker = SUID{ 0xDEE00U, 0x911U, 0x001234U };
        msg.streamId = 0x0A0B0C0DU;
        msg.serviceOptions = ROAM_GRP_SVC_EMERGENCY | 0x03U;
        CHECK(encode(msg) == expected({ 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x00U, 0x12U, 0x34U, 0x0AU, 0x0BU, 0x0CU, 0x0DU, 0x83U }));
    }

    SECTION("PTT_Grant_End") {
        for (uint8_t subFunc : { (uint8_t)NET_SUBFUNC::ROAM_GRP_PTT_GRANT, (uint8_t)NET_SUBFUNC::ROAM_GRP_PTT_END }) {
            GroupCallMessage msg = base(subFunc);
            msg.talker = SUID{ 0xDEE00U, 0x13BU, 0x0007D1U };
            msg.streamId = 0x00000042U;
            CHECK(encode(msg) == expected({ 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x07U, 0xD1U, 0x00U, 0x00U, 0x00U, 0x42U }));
        }
    }

    SECTION("PTT_Deny") {
        GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_PTT_DENY);
        msg.talker = SUID{ 0xDEE00U, 0x13BU, 0x0007D1U };
        msg.streamId = 0x00000042U;
        msg.reason = GroupPttDeny::PREEMPTED;
        CHECK(encode(msg) == expected({ 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x07U, 0xD1U, 0x00U, 0x00U, 0x00U, 0x42U, 0x05U }));
    }

    SECTION("PTT_Start_Unknown_Talker") {
        GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_PTT_START);
        msg.streamId = 0x00000042U;
        msg.serviceOptions = 0x02U;
        CHECK(encode(msg) == expected({ 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x42U, 0x02U }));
    }

    SECTION("Release") {
        GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE);
        msg.scope = GroupReleaseScope::CALL;
        msg.reason = GroupReleaseReason::HANG_TIME;
        CHECK(encode(msg) == expected({ 0x01U, 0x01U }));
    }
}

TEST_CASE("Group call release acknowledgement repeats the release octets", "[p25][network][roaming][grpcall][retransmit]")
{
    // sub-function $59, the odd value after GRP_CALL_RELEASE $58: a response, never answered
    CHECK(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK == 0x59U);
    CHECK(P25RoamingGroupCall::isGroupCallSubFunc(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK));
    CHECK_FALSE(P25Roaming::isRequest(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK));
    CHECK(P25RoamingGroupCall::messageLength(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK) == 25U);

    // scope CALL, reason HANG_TIME
    GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK);
    msg.scope = GroupReleaseScope::CALL;
    msg.reason = GroupReleaseReason::HANG_TIME;
    const std::vector<uint8_t> ack = expected({ 0x01U, 0x01U });
    CHECK(encode(msg) == ack);

    GroupCallMessage out;
    REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, ack.data(), (uint32_t)ack.size(), out) == RoamDecode::OK);
    CHECK(out.segmentId == 0x01020304U);
    CHECK(out.scope == GroupReleaseScope::CALL);
    CHECK(out.reason == GroupReleaseReason::HANG_TIME);

    // the same checks as a release: exact length, a strict scope
    CHECK(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, ack.data(), 24U, out) == RoamDecode::MALFORMED_LENGTH);
    std::vector<uint8_t> bad = ack;
    bad[23U] = 0x02U;
    CHECK(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, bad.data(), (uint32_t)bad.size(), out) == RoamDecode::OUT_OF_RANGE);
}

TEST_CASE("Group call codec decodes known-answer vectors", "[p25][network][roaming][grpcall]")
{
    const std::vector<uint8_t> request = expected({ 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x00U, 0x12U, 0x34U, 0x0AU, 0x0BU, 0x0CU, 0x0DU, 0x83U });
    GroupCallMessage msg;
    REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_PTT_REQUEST, request.data(), (uint32_t)request.size(), msg) == RoamDecode::OK);
    CHECK(msg.segmentId == 0x01020304U);
    CHECK(msg.callId == 0xCA11CA11U);
    CHECK(msg.sgid == (SGID{ 0xDEE00U, 0x911U, 0x0FA1U }));
    CHECK(msg.serving == (RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U }));
    CHECK(msg.talker == (SUID{ 0xDEE00U, 0x911U, 0x001234U }));
    CHECK(msg.streamId == 0x0A0B0C0DU);
    CHECK(msg.serviceOptions == 0x83U);
    CHECK(msg.hopCount == 8U);

    const std::vector<uint8_t> setup = expected({ 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0xC0U, 0x45U });
    REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_SETUP, setup.data(), (uint32_t)setup.size(), msg) == RoamDecode::OK);
    CHECK(msg.origin == (RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U }));
    CHECK(msg.flags == 0xC0U);
    CHECK(msg.serviceOptions == 0x45U);

    // hand-assembled from the documented layout: common 23 bytes, then the sub-function body
    auto decodeCommon = [](uint8_t subFunc, const std::vector<uint8_t>& bytes) {
        GroupCallMessage out;
        REQUIRE(P25RoamingGroupCall::decode(subFunc, bytes.data(), (uint32_t)bytes.size(), out) == RoamDecode::OK);
        CHECK(out.subFunc == subFunc);
        CHECK(out.version == 1U);
        CHECK(out.hopCount == 8U);
        CHECK(out.segmentId == 0x01020304U);
        CHECK(out.callId == 0xCA11CA11U);
        CHECK(out.sgid == (SGID{ 0xDEE00U, 0x911U, 0x0FA1U }));
        CHECK(out.serving == (RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U }));
        return out;
    };

    SECTION("Result") {
        // origin $DEE00.$22A RFSS $03, result SUCCESS, flags RF available + protected
        const GroupCallMessage out = decodeCommon(NET_SUBFUNC::ROAM_GRP_CALL_RESULT,
            expected({ 0x0DU, 0xEEU, 0x00U, 0x02U, 0x2AU, 0x03U, 0x00U, 0x60U }));
        CHECK(out.origin == (RfssIdentity{ 0xDEE00U, 0x22AU, 0x03U }));
        CHECK(out.result == GroupCallResult::SUCCESS);
        CHECK(out.flags == (ROAM_GRP_CALL_FLAG_RF_AVAILABLE | ROAM_GRP_CALL_FLAG_PROTECTED));
    }

    SECTION("Release") {
        // scope SEGMENT, reason LINK_DOWN
        const GroupCallMessage out = decodeCommon(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, expected({ 0x00U, 0x03U }));
        CHECK(out.scope == GroupReleaseScope::SEGMENT);
        CHECK(out.reason == GroupReleaseReason::LINK_DOWN);
    }

    SECTION("PTT_Deny") {
        // talker $DEE00.$911.$00ABCD, stream $11223344, reason BUSY
        const GroupCallMessage out = decodeCommon(NET_SUBFUNC::ROAM_GRP_PTT_DENY,
            expected({ 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x00U, 0xABU, 0xCDU, 0x11U, 0x22U, 0x33U, 0x44U, 0x01U }));
        CHECK(out.talker == (SUID{ 0xDEE00U, 0x911U, 0x00ABCDU }));
        CHECK(out.streamId == 0x11223344U);
        CHECK(out.reason == GroupPttDeny::BUSY);
    }

    SECTION("PTT_Grant") {
        // talker $DEE00.$13B.$0007D1, stream $00000099
        const GroupCallMessage out = decodeCommon(NET_SUBFUNC::ROAM_GRP_PTT_GRANT,
            expected({ 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x07U, 0xD1U, 0x00U, 0x00U, 0x00U, 0x99U }));
        CHECK(out.talker == (SUID{ 0xDEE00U, 0x13BU, 0x0007D1U }));
        CHECK(out.streamId == 0x00000099U);
    }

    SECTION("PTT_Start") {
        // talker $DEE00.$222.$00002A, stream $0A0B0C0D, service options emergency, priority 5
        const GroupCallMessage out = decodeCommon(NET_SUBFUNC::ROAM_GRP_PTT_START,
            expected({ 0x0DU, 0xEEU, 0x00U, 0x02U, 0x22U, 0x00U, 0x00U, 0x2AU, 0x0AU, 0x0BU, 0x0CU, 0x0DU, 0x85U }));
        CHECK(out.talker == (SUID{ 0xDEE00U, 0x222U, 0x00002AU }));
        CHECK(out.streamId == 0x0A0B0C0DU);
        CHECK(out.serviceOptions == (ROAM_GRP_SVC_EMERGENCY | 0x05U));
    }

    SECTION("PTT_End_Unknown_Talker") {
        // all-zero talker, stream $00000042
        const GroupCallMessage out = decodeCommon(NET_SUBFUNC::ROAM_GRP_PTT_END,
            expected({ 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x42U }));
        CHECK(out.talker == SUID());
        CHECK(out.streamId == 0x00000042U);
    }
}

TEST_CASE("Group call codec rejects malformed and out-of-range messages", "[p25][network][roaming][grpcall]")
{
    const std::vector<uint8_t> good = expected({ 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x07U, 0xD1U, 0x00U, 0x00U, 0x00U, 0x42U, 0x05U });
    GroupCallMessage untouched;
    untouched.callId = 0x55555555U;

    auto decodeDeny = [&](const std::vector<uint8_t>& bytes) {
        GroupCallMessage msg = untouched;
        const RoamDecode::E status = P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_PTT_DENY, bytes.data(), (uint32_t)bytes.size(), msg);
        if (status != RoamDecode::OK) {
            CHECK(msg.callId == 0x55555555U);
        }
        return status;
    };

    // the vector every rejection below starts from decodes
    REQUIRE(decodeDeny(good) == RoamDecode::OK);

    SECTION("Length_Must_Be_Exact") {
        std::vector<uint8_t> shorter(good.begin(), good.end() - 1);
        std::vector<uint8_t> longer = good;
        longer.push_back(0x00U);
        CHECK(decodeDeny(shorter) == RoamDecode::MALFORMED_LENGTH);
        CHECK(decodeDeny(longer) == RoamDecode::MALFORMED_LENGTH);
        GroupCallMessage msg;
        CHECK(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_PTT_DENY, nullptr, (uint32_t)good.size(), msg) == RoamDecode::MALFORMED_LENGTH);
    }

    SECTION("Version") {
        std::vector<uint8_t> bytes = good;
        bytes[0U] = 0x02U;
        CHECK(decodeDeny(bytes) == RoamDecode::BAD_VERSION);
    }

    SECTION("Unassigned_Sub_Function") {
        GroupCallMessage msg;
        CHECK(P25RoamingGroupCall::decode(0x5EU, good.data(), (uint32_t)good.size(), msg) == RoamDecode::UNKNOWN_SUBFUNC);
        CHECK(P25RoamingGroupCall::messageLength(0x5FU) == 0U);
    }

    SECTION("Field_Ranges") {
        std::vector<uint8_t> bytes = good;
        bytes[2U] = bytes[3U] = bytes[4U] = bytes[5U] = 0x00U;                  // segment ID 0
        CHECK(decodeDeny(bytes) == RoamDecode::OUT_OF_RANGE);

        bytes = good;
        bytes[15U] = bytes[16U] = 0x00U;                                        // Group ID 0
        CHECK(decodeDeny(bytes) == RoamDecode::OUT_OF_RANGE);

        bytes = good;
        bytes[20U] = bytes[21U] = 0x00U;                                        // serving System ID 0
        CHECK(decodeDeny(bytes) == RoamDecode::OUT_OF_RANGE);

        bytes = good;
        bytes[13U] = 0x10U;                                                     // SGID System ID above $FFF
        CHECK(decodeDeny(bytes) == RoamDecode::OUT_OF_RANGE);

        // the deny reason is informational: 0 is unspecified and an undefined reason reads as unspecified
        GroupCallMessage deny;
        bytes = good;
        bytes[35U] = 0x00U;                                                     // deny reason 0
        REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_PTT_DENY, bytes.data(), (uint32_t)bytes.size(), deny) == RoamDecode::OK);
        CHECK(deny.reason == GroupPttDeny::UNSPECIFIED);
        bytes[35U] = 0x05U;                                                     // the last reason
        REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_PTT_DENY, bytes.data(), (uint32_t)bytes.size(), deny) == RoamDecode::OK);
        CHECK(deny.reason == GroupPttDeny::PREEMPTED);
        bytes[35U] = 0x06U;                                                     // one past the last reason
        REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_PTT_DENY, bytes.data(), (uint32_t)bytes.size(), deny) == RoamDecode::OK);
        CHECK(deny.reason == GroupPttDeny::UNSPECIFIED);

        // the encoder stays strict
        uint8_t out[MSG_ROAM_GRP_CALL_MAX_LEN];
        deny.reason = 0x06U;
        CHECK(P25RoamingGroupCall::encode(deny, out, sizeof(out)) == 0U);
        deny.reason = GroupPttDeny::UNSPECIFIED;
        CHECK(P25RoamingGroupCall::encode(deny, out, sizeof(out)) == MSG_ROAM_GRP_PTT_DENY_LEN);
        CHECK(out[35U] == 0x00U);

        bytes = good;
        bytes[23U] = bytes[24U] = bytes[25U] = bytes[26U] = bytes[27U] = bytes[28U] = bytes[29U] = bytes[30U] = 0x00U;
        CHECK(decodeDeny(bytes) == RoamDecode::OUT_OF_RANGE);                   // a deny always names its talker
    }

    SECTION("Service_Options_Reserved_Bits") {
        GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_PTT_REQUEST);
        msg.talker = SUID{ 0xDEE00U, 0x911U, 0x001234U };
        msg.streamId = 1U;
        uint8_t buffer[MSG_ROAM_GRP_CALL_MAX_LEN];
        for (uint8_t bit : { 0x08U, 0x10U, 0x20U }) {
            msg.serviceOptions = bit;
            CHECK(P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer)) == 0U);
        }
        msg.serviceOptions = 0xC7U;
        CHECK(P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer)) == MSG_ROAM_GRP_PTT_REQUEST_LEN);
    }

    SECTION("Result_Codes_And_Failure_Flags") {
        GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_CALL_RESULT);
        msg.origin = RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U };
        uint8_t buffer[MSG_ROAM_GRP_CALL_MAX_LEN];
        msg.result = 0x55U;
        CHECK(P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer)) == 0U);
        msg.result = GroupCallResult::VCE_SG_UNKNOWN;
        msg.flags = ROAM_GRP_CALL_FLAG_RF_AVAILABLE;
        CHECK(P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer)) == 0U);
        msg.flags = 0U;
        CHECK(P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer)) == MSG_ROAM_GRP_CALL_RESULT_LEN);
    }

    SECTION("Release_Scope_And_Reason") {
        GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE);
        uint8_t buffer[MSG_ROAM_GRP_CALL_MAX_LEN];
        msg.scope = 2U;
        CHECK(P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer)) == 0U);
        msg.scope = GroupReleaseScope::SEGMENT;
        msg.reason = GroupReleaseReason::NO_MEMBERS + 1U;
        CHECK(P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer)) == 0U);
    }

    SECTION("Short_Output_Buffer") {
        GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE);
        uint8_t buffer[MSG_ROAM_GRP_CALL_RELEASE_LEN - 1U];
        CHECK(P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer)) == 0U);
    }
}

TEST_CASE("Group call release reasons are contiguous and an undefined one reads as normal", "[p25][network][roaming][grpcall]")
{
    // hand-assembled release: common 23 bytes, scope SEGMENT, then the reason byte under test
    auto decodeReason = [](uint8_t reason, uint8_t& decoded) {
        const std::vector<uint8_t> bytes = expected({ 0x00U, reason });
        GroupCallMessage msg;
        const RoamDecode::E status = P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, bytes.data(), (uint32_t)bytes.size(), msg);
        decoded = msg.reason;
        return status;
    };

    GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE);
    msg.scope = GroupReleaseScope::SEGMENT;
    uint8_t buffer[MSG_ROAM_GRP_CALL_MAX_LEN];

    SECTION("Defined") {
        // the wire values 0 - 5, in order
        CHECK((uint8_t)GroupReleaseReason::NORMAL == 0x00U);
        CHECK((uint8_t)GroupReleaseReason::HANG_TIME == 0x01U);
        CHECK((uint8_t)GroupReleaseReason::NO_RESPONSE == 0x02U);
        CHECK((uint8_t)GroupReleaseReason::LINK_DOWN == 0x03U);
        CHECK((uint8_t)GroupReleaseReason::DEREGISTERED == 0x04U);
        CHECK((uint8_t)GroupReleaseReason::NO_MEMBERS == 0x05U);
        for (uint8_t reason = 0x00U; reason <= 0x05U; reason++) {
            uint8_t decoded = 0xAAU;
            CHECK(decodeReason(reason, decoded) == RoamDecode::OK);
            CHECK(decoded == reason);
            msg.reason = reason;
            CHECK(encode(msg) == expected({ 0x00U, reason }));
        }
    }

    SECTION("Undefined") {
        // 6 is one past the last reason
        for (uint8_t reason : { (uint8_t)0x06U, (uint8_t)0x07U, (uint8_t)0xFFU }) {
            uint8_t decoded = 0xAAU;
            CHECK(decodeReason(reason, decoded) == RoamDecode::OK);
            CHECK(decoded == GroupReleaseReason::NORMAL);
            msg.reason = reason;
            CHECK(P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer)) == 0U);
        }
    }

    SECTION("Scope_Stays_Strict") {
        const std::vector<uint8_t> bytes = expected({ 0x02U, 0x00U });
        GroupCallMessage out;
        CHECK(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, bytes.data(), (uint32_t)bytes.size(), out) == RoamDecode::OUT_OF_RANGE);
    }
}

TEST_CASE("Group call messages are told apart from other ROAMING messages", "[p25][network][roaming][grpcall]")
{
    CHECK(P25RoamingGroupCall::isGroupCallSubFunc(0x50U));
    CHECK(P25RoamingGroupCall::isGroupCallSubFunc(0x5FU));
    CHECK_FALSE(P25RoamingGroupCall::isGroupCallSubFunc(0x4FU));
    CHECK_FALSE(P25RoamingGroupCall::isGroupCallSubFunc(0x60U));

    // a general response is group call control's when byte 6 names a group call request
    uint8_t gen[MSG_ROAM_GEN_RSP_LEN] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x07U, 0x52U, 0x1CU };
    CHECK(P25RoamingGroupCall::isGroupCallMessage(NET_SUBFUNC::ROAM_GEN_RSP, gen, sizeof(gen)));
    gen[6U] = 0x40U;
    CHECK_FALSE(P25RoamingGroupCall::isGroupCallMessage(NET_SUBFUNC::ROAM_GEN_RSP, gen, sizeof(gen)));
    CHECK_FALSE(P25RoamingGroupCall::isGroupCallMessage(NET_SUBFUNC::ROAM_GEN_RSP, gen, sizeof(gen) - 1U));
}

TEST_CASE("Confirmed group call messages encode known-answer vectors", "[p25][network][roaming][grpcall][confirmed]")
{
    SECTION("PTT_Wait") {
        GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_PTT_WAIT);
        msg.talker = SUID{ 0xDEE00U, 0x13BU, 0x0007D1U };
        msg.streamId = 0x00000042U;
        CHECK(encode(msg) == expected({ 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x07U, 0xD1U, 0x00U, 0x00U, 0x00U, 0x42U }));
        CHECK(P25RoamingGroupCall::messageLength(NET_SUBFUNC::ROAM_GRP_PTT_WAIT) == 35U);
    }

    SECTION("Modify_And_Ack") {
        for (uint8_t subFunc : { (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK }) {
            GroupCallMessage msg = base(subFunc);
            msg.origin = RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U };
            msg.flags = ROAM_GRP_CALL_FLAG_RF_AVAILABLE;
            msg.sequence = 0x1234U;
            CHECK(encode(msg) == expected({ 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x40U, 0x12U, 0x34U }));
            msg.flags = 0U;
            msg.sequence = 0xFFFFU;
            CHECK(encode(msg) == expected({ 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x00U, 0xFFU, 0xFFU }));
        }
    }

    SECTION("Result_Confirmed") {
        GroupCallMessage msg = base(NET_SUBFUNC::ROAM_GRP_CALL_RESULT);
        msg.origin = RfssIdentity{ 0xDEE00U, 0x911U, 0x02U };
        msg.result = GroupCallResult::SUCCESS;
        msg.flags = ROAM_GRP_CALL_FLAG_CONFIRMED | ROAM_GRP_CALL_FLAG_PROTECTED;
        CHECK(encode(msg) == expected({ 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x02U, 0x00U, 0xA0U }));
        msg.flags = ROAM_GRP_CALL_FLAG_CONFIRMED | ROAM_GRP_CALL_FLAG_RF_AVAILABLE;
        CHECK(encode(msg) == expected({ 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x02U, 0x00U, 0xC0U }));
    }

    SECTION("Host_RF_Status") {
        GroupCallMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS;
        msg.flags = ROAM_GRP_HOST_RF_AVAILABLE;
        CHECK(encode(msg) == std::vector<uint8_t>({ 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x80U }));
        msg.flags = 0U;
        CHECK(encode(msg) == std::vector<uint8_t>({ 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U }));
    }

    SECTION("Host_Floor_Wait") {
        GroupCallMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT;
        msg.sgid = SGID{ 0xDEE00U, 0x911U, 0x0FA1U };
        msg.talker = SUID{ 0xDEE00U, 0x13BU, 0x0007D1U };
        CHECK(encode(msg) == std::vector<uint8_t>({ 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U,
            0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U,
            0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x07U, 0xD1U }));
    }
}

TEST_CASE("Confirmed group call messages decode known-answer vectors and reject undefined values", "[p25][network][roaming][grpcall][confirmed]")
{
    SECTION("Modify") {
        const std::vector<uint8_t> bytes = expected({ 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x40U, 0x80U, 0x01U });
        GroupCallMessage msg;
        REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, bytes.data(), (uint32_t)bytes.size(), msg) == RoamDecode::OK);
        CHECK(msg.segmentId == 0x01020304U);
        CHECK(msg.callId == 0xCA11CA11U);
        CHECK(msg.sgid == (SGID{ 0xDEE00U, 0x911U, 0x0FA1U }));
        CHECK(msg.serving == (RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U }));
        CHECK(msg.origin == (RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U }));
        CHECK(msg.flags == ROAM_GRP_CALL_FLAG_RF_AVAILABLE);
        CHECK(msg.sequence == 0x8001U);

        // only the RF flag is defined; the length is exact
        std::vector<uint8_t> bad = bytes;
        for (uint8_t flag : { 0x80U, 0x20U, 0x01U }) {
            bad[29U] = flag;
            CHECK(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, bad.data(), (uint32_t)bad.size(), msg) == RoamDecode::OUT_OF_RANGE);
        }
        CHECK(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, bytes.data(), (uint32_t)bytes.size() - 1U, msg) == RoamDecode::MALFORMED_LENGTH);
        bad = bytes;
        bad[26U] = bad[27U] = 0x00U;                                            // originating System ID 0
        CHECK(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK, bad.data(), (uint32_t)bad.size(), msg) == RoamDecode::OUT_OF_RANGE);
    }

    SECTION("PTT_Wait") {
        const std::vector<uint8_t> bytes = expected({ 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x07U, 0xD1U, 0x00U, 0x00U, 0x00U, 0x42U });
        GroupCallMessage msg;
        REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_PTT_WAIT, bytes.data(), (uint32_t)bytes.size(), msg) == RoamDecode::OK);
        CHECK(msg.talker == (SUID{ 0xDEE00U, 0x13BU, 0x0007D1U }));
        CHECK(msg.streamId == 0x42U);

        // a wait names its talker and stream
        std::vector<uint8_t> bad = bytes;
        bad[31U] = bad[32U] = bad[33U] = bad[34U] = 0x00U;
        CHECK(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_PTT_WAIT, bad.data(), (uint32_t)bad.size(), msg) == RoamDecode::OUT_OF_RANGE);
    }

    SECTION("Result_Confirmed_Flag") {
        const std::vector<uint8_t> bytes = expected({ 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x02U, 0x00U, 0x80U });
        GroupCallMessage msg;
        REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_RESULT, bytes.data(), (uint32_t)bytes.size(), msg) == RoamDecode::OK);
        CHECK(msg.flags == ROAM_GRP_CALL_FLAG_CONFIRMED);
        std::vector<uint8_t> bad = bytes;
        bad[30U] = 0x10U;
        CHECK(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_RESULT, bad.data(), (uint32_t)bad.size(), msg) == RoamDecode::OUT_OF_RANGE);
    }

    SECTION("Host_Messages") {
        const uint8_t status[7U] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x80U };
        GroupCallMessage msg;
        REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS, status, sizeof(status), msg) == RoamDecode::OK);
        CHECK(msg.flags == ROAM_GRP_HOST_RF_AVAILABLE);
        uint8_t bad[7U];
        ::memcpy(bad, status, sizeof(bad));
        bad[6U] = 0x40U;
        CHECK(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS, bad, sizeof(bad), msg) == RoamDecode::OUT_OF_RANGE);
        bad[6U] = 0x80U;
        bad[0U] = 0x02U;
        CHECK(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS, bad, sizeof(bad), msg) == RoamDecode::BAD_VERSION);
        CHECK(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS, status, sizeof(status) - 1U, msg) == RoamDecode::MALFORMED_LENGTH);

        const std::vector<uint8_t> wait = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U,
            0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U,
            0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x07U, 0xD1U };
        REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT, wait.data(), (uint32_t)wait.size(), msg) == RoamDecode::OK);
        CHECK(msg.sgid == (SGID{ 0xDEE00U, 0x911U, 0x0FA1U }));
        CHECK(msg.talker == (SUID{ 0xDEE00U, 0x13BU, 0x0007D1U }));
        std::vector<uint8_t> badWait = wait;
        badWait[11U] = badWait[12U] = 0x00U;                                    // Group ID 0
        CHECK(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT, badWait.data(), (uint32_t)badWait.size(), msg) == RoamDecode::OUT_OF_RANGE);
        badWait = wait;
        badWait[18U] = badWait[19U] = badWait[20U] = 0x00U;                     // talker Unit ID 0
        CHECK(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT, badWait.data(), (uint32_t)badWait.size(), msg) == RoamDecode::OUT_OF_RANGE);

        CHECK(P25RoamingGroupCall::isHostSubFunc(NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS));
        CHECK(P25RoamingGroupCall::isHostSubFunc(NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT));
        CHECK_FALSE(P25RoamingGroupCall::isHostSubFunc(NET_SUBFUNC::ROAM_GRP_CALL_MODIFY));
    }
}

TEST_CASE("Confirmed group call procedures are negotiated at login with unit call control, compatibly", "[p25][network][roaming][grpcall][confirmed]")
{
    SECTION("RPTC_Object") {
        json::object offer = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 1U, true, true);
        REQUIRE(offer.find("groupCallConfirmed") != offer.end());
        CHECK(offer["groupCallConfirmed"].get<uint32_t>() == ROAM_CONFIG_CONFIRMED_GROUP_VERSION);
        json::object plain = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 1U, true, false);
        CHECK(plain.find("groupCallConfirmed") == plain.end());

        json::object config;
        RoamingPeerConfig peer;
        config["p25Roaming"].set<json::object>(offer);
        REQUIRE(P25Roaming::parseConfig(config, peer));
        CHECK(peer.confirmedGroup);

        // an older peer of the branch offers unit call control without it
        json::object older = offer;
        older.erase("groupCallConfirmed");
        config["p25Roaming"].set<json::object>(older);
        REQUIRE(P25Roaming::parseConfig(config, peer));
        CHECK(peer.unitCall);
        CHECK_FALSE(peer.confirmedGroup);

        // never without unit call control; a non-numeric value fails the object
        json::object alone = plain;
        uint32_t one = 1U;
        alone["groupCallConfirmed"].set<uint32_t>(one);
        config["p25Roaming"].set<json::object>(alone);
        REQUIRE(P25Roaming::parseConfig(config, peer));
        CHECK_FALSE(peer.confirmedGroup);
        json::object wrong = offer;
        std::string text = "1";
        wrong["groupCallConfirmed"].set<std::string>(text);
        config["p25Roaming"].set<json::object>(wrong);
        CHECK_FALSE(P25Roaming::parseConfig(config, peer));
    }

    SECTION("RPTC_ACK_Bit_3") {
        uint8_t payload[CONFIG_ACK_ROAMING_LEN];
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, true, 1U, false, true) == 7U);
        CHECK(std::vector<uint8_t>(payload, payload + 7U) == std::vector<uint8_t>({ 0xE8U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U }));
        // without unit call control, or not asked for, the byte is the one an older master sends
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, false, 1U, false, true) == 7U);
        CHECK(payload[0U] == 0xC0U);
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, true, 1U, false, false) == 7U);
        CHECK(payload[0U] == 0xE0U);

        bool capable = false;
        uint32_t netId = 0U;
        uint32_t sysId = 0U;
        bool unitCall = false;
        uint8_t version = 0U;
        bool systemWuid = true;
        bool confirmed = false;
        const uint8_t ack[7U] = { 0xE8U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U };
        REQUIRE(P25Roaming::decodeConfigAck(ack, sizeof(ack), capable, netId, sysId, &unitCall, &version, &systemWuid, &confirmed));
        CHECK(capable);
        CHECK(unitCall);
        CHECK_FALSE(systemWuid);
        CHECK(confirmed);

        // the bit means nothing without unit call control; an older master never sets it
        const uint8_t noUnitCall[7U] = { 0xC8U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U };
        REQUIRE(P25Roaming::decodeConfigAck(noUnitCall, sizeof(noUnitCall), capable, netId, sysId, &unitCall, &version, &systemWuid, &confirmed));
        CHECK_FALSE(confirmed);
        const uint8_t older[7U] = { 0xE0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U };
        REQUIRE(P25Roaming::decodeConfigAck(older, sizeof(older), capable, netId, sysId, &unitCall, &version, &systemWuid, &confirmed));
        CHECK_FALSE(confirmed);
        const uint8_t notCapable[1U] = { 0x88U };
        confirmed = true;
        REQUIRE(P25Roaming::decodeConfigAck(notCapable, sizeof(notCapable), capable, netId, sysId, &unitCall, &version, &systemWuid, &confirmed));
        CHECK_FALSE(confirmed);

        // an older peer's decoder reads the new bit as nothing it knows
        REQUIRE(P25Roaming::decodeConfigAck(ack, sizeof(ack), capable, netId, sysId, &unitCall, &version, &systemWuid));
        CHECK(unitCall);
        CHECK_FALSE(systemWuid);
    }
}
