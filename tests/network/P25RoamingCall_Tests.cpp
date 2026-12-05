// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "common/Defines.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingCall.h"
#include "common/network/RTPFNEHeader.h"
#include "common/json/json.h"

#include <catch2/catch_test_macros.hpp>

#include <cstring>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    /** @brief Hand-written common part of every call message below (header and call identity). */
    const std::vector<uint8_t> CALL_COMMON = {
        0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U,                                   // version, hop, segment ID
        0xCAU, 0x11U, 0x00U, 0x01U,                                                 // call ID
        0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U,                                   // origin $DEE00.$13B RFSS 1
        0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0x42U, 0x40U,                     // calling $DEE00.$911.$0F4240
        0x0DU, 0xEEU, 0x00U, 0x02U, 0x22U, 0x00U, 0x00U, 0x2AU                      // called $DEE00.$222.$00002A
    };

    /**
     * @brief Builds a message carrying the call identity of CALL_COMMON.
     * @param subFunc Sub-function.
     * @returns CallMessage Message.
     */
    CallMessage commonMessage(uint8_t subFunc)
    {
        CallMessage msg;
        msg.subFunc = subFunc;
        msg.segmentId = 0x12345678U;
        msg.callId = 0xCA110001U;
        msg.origin = RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U };
        msg.calling = SUID{ 0xDEE00U, 0x911U, 0x0F4240U };
        msg.called = SUID{ 0xDEE00U, 0x222U, 0x00002AU };
        return msg;
    }

    /**
     * @brief Concatenates the common part and a body.
     * @param body Body bytes.
     * @returns std::vector<uint8_t> Message bytes.
     */
    std::vector<uint8_t> withBody(const std::vector<uint8_t>& body)
    {
        std::vector<uint8_t> out = CALL_COMMON;
        out.insert(out.end(), body.begin(), body.end());
        return out;
    }

    /**
     * @brief Encodes a message to a byte vector.
     * @param msg Message.
     * @returns std::vector<uint8_t> Bytes (empty on failure).
     */
    std::vector<uint8_t> encoded(const CallMessage& msg)
    {
        uint8_t buffer[MSG_ROAM_CALL_MAX_LEN + 4U];
        const uint32_t len = P25RoamingCall::encode(msg, buffer, sizeof(buffer));
        return std::vector<uint8_t>(buffer, buffer + len);
    }
} // namespace

TEST_CASE("P25 roaming call control sub-function range", "[p25][network][roaming][call][codec]")
{
    SECTION("Sub_Functions_Use_The_Reserved_Call_Range") {
        CHECK(P25RoamingCall::isCallSubFunc(0x40U));
        CHECK(P25RoamingCall::isCallSubFunc(0x4FU));
        CHECK_FALSE(P25RoamingCall::isCallSubFunc(0x3FU));
        CHECK_FALSE(P25RoamingCall::isCallSubFunc(0x50U));
        CHECK_FALSE(P25RoamingCall::isCallSubFunc(NET_SUBFUNC::ROAM_SERVING_REG));
    }
}

TEST_CASE("P25 roaming call control codec known-answer bytes", "[p25][network][roaming][call][codec]")
{
    SECTION("Setup") {
        CallMessage msg = commonMessage(NET_SUBFUNC::ROAM_CALL_SETUP);
        msg.targetRole = CallRole::CALLING_HOME;
        msg.flags = ROAM_CALL_FLAG_DIRECT | ROAM_CALL_FLAG_EMERGENCY;
        msg.priority = 5U;
        msg.serviceOptions = 0x80U;
        msg.initialTx = CallInitialTx::NONE;
        const std::vector<uint8_t> expected = withBody({ 0x01U, 0x90U, 0x05U, 0x80U, 0x00U });
        CHECK(encoded(msg) == expected);

        CallMessage out;
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_SETUP, expected.data(), (uint32_t)expected.size(), out) == RoamDecode::OK);
        CHECK(out.segmentId == 0x12345678U);
        CHECK(out.callId == 0xCA110001U);
        CHECK(out.origin == RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U });
        CHECK(out.calling == SUID{ 0xDEE00U, 0x911U, 0x0F4240U });
        CHECK(out.called == SUID{ 0xDEE00U, 0x222U, 0x00002AU });
        CHECK(out.targetRole == CallRole::CALLING_HOME);
        CHECK(out.flags == 0x90U);
        CHECK(out.priority == 5U);
        CHECK(out.serviceOptions == 0x80U);
        CHECK(out.initialTx == CallInitialTx::NONE);
    }

    SECTION("Progress") {
        CallMessage msg = commonMessage(NET_SUBFUNC::ROAM_CALL_PROGRESS);
        msg.progress = CallProgress::NO_RF_AT_CALLED_SERV;
        const std::vector<uint8_t> expected = withBody({ 0x02U });
        CHECK(encoded(msg) == expected);

        CallMessage out;
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_PROGRESS, expected.data(), (uint32_t)expected.size(), out) == RoamDecode::OK);
        CHECK(out.progress == CallProgress::NO_RF_AT_CALLED_SERV);
    }

    SECTION("Result_Success_And_Failure") {
        CallMessage msg = commonMessage(NET_SUBFUNC::ROAM_CALL_RESULT);
        msg.result = CallResult::SUCCESS;
        msg.flags = ROAM_CALL_FLAG_RF_AVAILABLE | ROAM_CALL_FLAG_FULL_DUPLEX;
        msg.initialTx = CallInitialTx::CALLING;
        const std::vector<uint8_t> success = withBody({ 0x00U, 0xC0U, 0x01U });
        CHECK(encoded(msg) == success);

        CallMessage out;
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_RESULT, success.data(), (uint32_t)success.size(), out) == RoamDecode::OK);
        CHECK(out.result == CallResult::SUCCESS);
        CHECK(out.flags == 0xC0U);
        CHECK(out.initialTx == CallInitialTx::CALLING);

        msg.result = CallResult::VCE_CALLED_SU_BUSY;
        msg.flags = 0U;
        msg.initialTx = CallInitialTx::NONE;
        const std::vector<uint8_t> failure = withBody({ 0x29U, 0x00U, 0x00U });
        CHECK(encoded(msg) == failure);
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_RESULT, failure.data(), (uint32_t)failure.size(), out) == RoamDecode::OK);
        CHECK(out.result == CallResult::VCE_CALLED_SU_BUSY);
    }

    SECTION("Confirm_And_Release") {
        CallMessage msg = commonMessage(NET_SUBFUNC::ROAM_CALL_CONFIRM);
        msg.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        const std::vector<uint8_t> confirm = withBody({ 0x80U });
        CHECK(encoded(msg) == confirm);

        CallMessage conf;
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_CONFIRM, confirm.data(), (uint32_t)confirm.size(), conf) == RoamDecode::OK);
        CHECK(conf.subFunc == NET_SUBFUNC::ROAM_CALL_CONFIRM);
        CHECK(conf.version == 1U);
        CHECK(conf.hopCount == 8U);
        CHECK(conf.segmentId == 0x12345678U);
        CHECK(conf.callId == 0xCA110001U);
        CHECK(conf.origin == RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U });
        CHECK(conf.calling == SUID{ 0xDEE00U, 0x911U, 0x0F4240U });
        CHECK(conf.called == SUID{ 0xDEE00U, 0x222U, 0x00002AU });
        CHECK(conf.flags == ROAM_CALL_FLAG_RF_AVAILABLE);

        msg = commonMessage(NET_SUBFUNC::ROAM_CALL_RELEASE);
        msg.direction = CallReleaseDir::TOWARD_CALLING;
        msg.reason = CallReleaseReason::HANG_TIME;
        const std::vector<uint8_t> release = withBody({ 0x01U, 0x02U });
        CHECK(encoded(msg) == release);

        CallMessage out;
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_RELEASE, release.data(), (uint32_t)release.size(), out) == RoamDecode::OK);
        CHECK(out.direction == CallReleaseDir::TOWARD_CALLING);
        CHECK(out.reason == CallReleaseReason::HANG_TIME);
    }
}

TEST_CASE("P25 roaming call control acknowledgements: known-answer bytes", "[p25][network][roaming][call][codec][retransmit]")
{
    SECTION("Release_Acknowledgement_Repeats_The_Release_Octets") {
        // sub-function $47, the odd value after CALL_RELEASE $46: a response, never answered
        CHECK(NET_SUBFUNC::ROAM_CALL_RELEASE_ACK == 0x47U);
        CHECK(P25RoamingCall::isCallSubFunc(NET_SUBFUNC::ROAM_CALL_RELEASE_ACK));
        CHECK_FALSE(P25Roaming::isRequest(NET_SUBFUNC::ROAM_CALL_RELEASE_ACK));
        CHECK(P25RoamingCall::messageLength(NET_SUBFUNC::ROAM_CALL_RELEASE_ACK) == 34U);

        // direction 1 (toward the calling side), reason 2 (Tu2uhangtime), as in the release it acknowledges
        CallMessage msg = commonMessage(NET_SUBFUNC::ROAM_CALL_RELEASE_ACK);
        msg.direction = CallReleaseDir::TOWARD_CALLING;
        msg.reason = CallReleaseReason::HANG_TIME;
        const std::vector<uint8_t> ack = withBody({ 0x01U, 0x02U });
        CHECK(encoded(msg) == ack);

        CallMessage out;
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_RELEASE_ACK, ack.data(), (uint32_t)ack.size(), out) == RoamDecode::OK);
        CHECK(out.subFunc == NET_SUBFUNC::ROAM_CALL_RELEASE_ACK);
        CHECK(out.segmentId == 0x12345678U);
        CHECK(out.callId == 0xCA110001U);
        CHECK(out.direction == CallReleaseDir::TOWARD_CALLING);
        CHECK(out.reason == CallReleaseReason::HANG_TIME);

        // the same checks as a release: exact length, a strict direction
        CallMessage untouched;
        untouched.callId = 0xDEADBEEFU;
        CHECK(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_RELEASE_ACK, ack.data(), 33U, untouched) == RoamDecode::MALFORMED_LENGTH);
        std::vector<uint8_t> bad = ack;
        bad[32U] = 0x02U;
        CHECK(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_RELEASE_ACK, bad.data(), (uint32_t)bad.size(), untouched) == RoamDecode::OUT_OF_RANGE);
        CHECK(untouched.callId == 0xDEADBEEFU);
    }

    SECTION("Failure_Confirm_Is_A_Confirm_Without_Flags") {
        CallMessage msg = commonMessage(NET_SUBFUNC::ROAM_CALL_CONFIRM);
        msg.flags = 0U;
        const std::vector<uint8_t> confirm = withBody({ 0x00U });
        CHECK(encoded(msg) == confirm);
        CHECK(confirm.size() == MSG_ROAM_CALL_IDENTITY_LEN + 1U);

        CallMessage out;
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_CONFIRM, confirm.data(), (uint32_t)confirm.size(), out) == RoamDecode::OK);
        CHECK(out.flags == 0U);
    }
}

TEST_CASE("P25 roaming call control decoder rejects truncation and out-of-range fields", "[p25][network][roaming][call][codec]")
{
    CallMessage untouched;
    untouched.callId = 0xDEADBEEFU;

    SECTION("Truncated_And_Overlong") {
        const uint8_t subFuncs[5U] = { NET_SUBFUNC::ROAM_CALL_SETUP, NET_SUBFUNC::ROAM_CALL_PROGRESS, NET_SUBFUNC::ROAM_CALL_RESULT,
            NET_SUBFUNC::ROAM_CALL_CONFIRM, NET_SUBFUNC::ROAM_CALL_RELEASE };
        uint8_t buffer[MSG_ROAM_CALL_MAX_LEN + 1U];
        ::memset(buffer, 0x00U, sizeof(buffer));
        for (uint8_t subFunc : subFuncs) {
            const uint32_t len = P25RoamingCall::messageLength(subFunc);
            CHECK(P25RoamingCall::decode(subFunc, buffer, len - 1U, untouched) == RoamDecode::MALFORMED_LENGTH);
            CHECK(P25RoamingCall::decode(subFunc, buffer, len + 1U, untouched) == RoamDecode::MALFORMED_LENGTH);
            CHECK(P25RoamingCall::decode(subFunc, nullptr, len, untouched) == RoamDecode::MALFORMED_LENGTH);
        }
        CHECK(P25RoamingCall::decode(0x42U, buffer, 33U, untouched) == RoamDecode::UNKNOWN_SUBFUNC);
        CHECK(untouched.callId == 0xDEADBEEFU);
    }

    SECTION("Bad_Version") {
        std::vector<uint8_t> bytes = withBody({ 0x80U });
        bytes[0U] = 0x02U;
        CHECK(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_CONFIRM, bytes.data(), (uint32_t)bytes.size(), untouched) == RoamDecode::BAD_VERSION);
    }

    SECTION("Out_Of_Range") {
        std::vector<uint8_t> bytes;
        auto rejects = [&](uint8_t subFunc) {
            return P25RoamingCall::decode(subFunc, bytes.data(), (uint32_t)bytes.size(), untouched) == RoamDecode::OUT_OF_RANGE;
        };

        bytes = withBody({ 0x04U, 0x00U, 0x00U, 0x00U, 0x00U });                     // role 4
        CHECK(rejects(NET_SUBFUNC::ROAM_CALL_SETUP));
        bytes = withBody({ 0x00U, 0x04U, 0x00U, 0x00U, 0x00U });                     // undefined flag bit
        CHECK(rejects(NET_SUBFUNC::ROAM_CALL_SETUP));
        bytes = withBody({ 0x00U, 0x00U, 0x0BU, 0x00U, 0x00U });                     // priority 11
        CHECK(rejects(NET_SUBFUNC::ROAM_CALL_SETUP));
        bytes = withBody({ 0x00U, 0x00U, 0x00U, 0x00U, 0x03U });                     // initial transmitter 3
        CHECK(rejects(NET_SUBFUNC::ROAM_CALL_SETUP));
        bytes = withBody({ 0x00U, 0x80U, 0x00U });                                   // success without initial transmitter
        CHECK(rejects(NET_SUBFUNC::ROAM_CALL_RESULT));
        bytes = withBody({ 0x29U, 0x80U, 0x00U });                                   // failure with flags
        CHECK(rejects(NET_SUBFUNC::ROAM_CALL_RESULT));
        bytes = withBody({ 0x50U, 0x00U, 0x00U });                                   // provisional code as a result
        CHECK(rejects(NET_SUBFUNC::ROAM_CALL_RESULT));
        bytes = withBody({ 0x7EU, 0x00U, 0x00U });                                   // unknown code
        CHECK(rejects(NET_SUBFUNC::ROAM_CALL_RESULT));
        bytes = withBody({ 0x40U });                                                 // confirm flag other than RF
        CHECK(rejects(NET_SUBFUNC::ROAM_CALL_CONFIRM));
        bytes = withBody({ 0x02U, 0x00U });                                          // direction 2
        CHECK(rejects(NET_SUBFUNC::ROAM_CALL_RELEASE));

        bytes = withBody({ 0x00U, 0x00U });
        bytes[23U] = 0x00U;
        bytes[22U] = 0x00U;
        bytes[21U] = 0x00U;                                                          // calling Unit ID 0
        CHECK(rejects(NET_SUBFUNC::ROAM_CALL_RELEASE));
        bytes = withBody({ 0x00U, 0x00U });
        bytes[27U] = 0x00U;
        bytes[28U] = 0x00U;                                                          // called System ID 0
        CHECK(rejects(NET_SUBFUNC::ROAM_CALL_RELEASE));
        bytes = withBody({ 0x00U, 0x00U });
        bytes[10U] = 0x10U;                                                          // origin WACN over 20 bits
        CHECK(rejects(NET_SUBFUNC::ROAM_CALL_RELEASE));
        CHECK(untouched.callId == 0xDEADBEEFU);

        // informational fields read leniently: an undefined progress is unspecified, an undefined release reason normal
        CallMessage lenient;
        bytes = withBody({ 0x00U });                                                 // progress 0 (unspecified)
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_PROGRESS, bytes.data(), (uint32_t)bytes.size(), lenient) == RoamDecode::OK);
        CHECK(lenient.progress == CallProgress::UNSPECIFIED);
        bytes = withBody({ 0x02U });                                                 // progress 2 (maximum)
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_PROGRESS, bytes.data(), (uint32_t)bytes.size(), lenient) == RoamDecode::OK);
        CHECK(lenient.progress == CallProgress::NO_RF_AT_CALLED_SERV);
        bytes = withBody({ 0x03U });                                                 // progress 3 (one past)
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_PROGRESS, bytes.data(), (uint32_t)bytes.size(), lenient) == RoamDecode::OK);
        CHECK(lenient.progress == CallProgress::UNSPECIFIED);
        bytes = withBody({ 0x00U, 0x06U });                                          // reason 6 (maximum)
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_RELEASE, bytes.data(), (uint32_t)bytes.size(), lenient) == RoamDecode::OK);
        CHECK(lenient.reason == CallReleaseReason::ROAMED);
        bytes = withBody({ 0x00U, 0x07U });                                          // reason 7 (one past)
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_RELEASE, bytes.data(), (uint32_t)bytes.size(), lenient) == RoamDecode::OK);
        CHECK(lenient.reason == CallReleaseReason::NORMAL);
        bytes = withBody({ 0x01U, 0xFFU });
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_RELEASE, bytes.data(), (uint32_t)bytes.size(), lenient) == RoamDecode::OK);
        CHECK(lenient.direction == CallReleaseDir::TOWARD_CALLING);
        CHECK(lenient.reason == CallReleaseReason::NORMAL);

        // the encoder stays strict
        uint8_t out[MSG_ROAM_CALL_MAX_LEN];
        lenient.reason = 7U;
        CHECK(P25RoamingCall::encode(lenient, out, sizeof(out)) == 0U);
        lenient.subFunc = NET_SUBFUNC::ROAM_CALL_PROGRESS;
        lenient.progress = 3U;
        CHECK(P25RoamingCall::encode(lenient, out, sizeof(out)) == 0U);
        lenient.version = 2U;
        lenient.progress = CallProgress::RINGING;
        CHECK(P25RoamingCall::encode(lenient, out, sizeof(out)) == 0U);
    }

    SECTION("Encoder_Refuses_Invalid_Messages") {
        CallMessage msg = commonMessage(NET_SUBFUNC::ROAM_CALL_RESULT);
        msg.result = CallResult::SUCCESS;
        uint8_t buffer[MSG_ROAM_CALL_MAX_LEN];
        CHECK(P25RoamingCall::encode(msg, buffer, sizeof(buffer)) == 0U);           // success without initial transmitter
        msg.initialTx = CallInitialTx::CALLING;
        CHECK(P25RoamingCall::encode(msg, buffer, MSG_ROAM_CALL_RESULT_LEN - 1U) == 0U);
        CHECK(P25RoamingCall::encode(msg, buffer, sizeof(buffer)) == MSG_ROAM_CALL_RESULT_LEN);
    }

    SECTION("General_Response_For_A_Call_Request_Is_Call_Control") {
        const uint8_t gen[8U] = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x40U, 0x1CU };
        CHECK(P25RoamingCall::isCallMessage(NET_SUBFUNC::ROAM_GEN_RSP, gen, sizeof(gen)));
        const uint8_t mobility[8U] = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x00U, 0x1CU };
        CHECK_FALSE(P25RoamingCall::isCallMessage(NET_SUBFUNC::ROAM_GEN_RSP, mobility, sizeof(mobility)));
        CHECK_FALSE(P25RoamingCall::isCallMessage(NET_SUBFUNC::ROAM_GEN_RSP, gen, 7U));
        CHECK(P25RoamingCall::isCallMessage(NET_SUBFUNC::ROAM_CALL_RELEASE, nullptr, 0U));
        CHECK_FALSE(P25RoamingCall::isCallMessage(NET_SUBFUNC::ROAM_SERVING_REG, gen, sizeof(gen)));
    }
}

TEST_CASE("P25 roaming Serving Registration Response carries the unit service profile", "[p25][network][roaming][call][codec]")
{
    const std::vector<uint8_t> legacy = {
        0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U,                                   // header
        0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0x42U, 0x40U,                     // SUID
        0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x01U, 0x00U                             // result, expires 18000, access, flags
    };

    SECTION("Profile_Form_Known_Answer") {
        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        msg.txnId = 0x12345678U;
        msg.suid = SUID{ 0xDEE00U, 0x911U, 0x0F4240U };
        msg.result = RoamResult::SUCCESS;
        msg.expires = 18000U;
        msg.access = RoamAccess::FULL;
        msg.hasUnitProfile = true;
        msg.unitProfile.unitCall = RoamUnitCall::BOTH;
        msg.unitProfile.priority = 7U;
        msg.unitProfile.fullDuplex = true;
        msg.unitProfile.secure = true;
        msg.unitProfile.availCheck = RoamAvailCheck::DIRECT_ONLY;
        msg.unitProfile.prefSetup = RoamPrefSetup::DIRECT;

        std::vector<uint8_t> expected = legacy;
        const std::vector<uint8_t> profile = { 0x03U, 0x07U, 0x01U, 0x01U, 0x02U, 0x01U };
        expected.insert(expected.end(), profile.begin(), profile.end());

        uint8_t buffer[MSG_ROAM_MAX_LEN];
        REQUIRE(P25Roaming::encode(msg, buffer, sizeof(buffer)) == MSG_ROAM_SERVING_REG_RSP_PROFILE_LEN);
        CHECK(std::vector<uint8_t>(buffer, buffer + MSG_ROAM_SERVING_REG_RSP_PROFILE_LEN) == expected);

        RoamingMessage out;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, expected.data(), (uint32_t)expected.size(), out) == RoamDecode::OK);
        CHECK(out.hasUnitProfile);
        CHECK(out.unitProfile == msg.unitProfile);

        // without the profile the 21-byte form an older peer reads is unchanged
        msg.hasUnitProfile = false;
        REQUIRE(P25Roaming::encode(msg, buffer, sizeof(buffer)) == MSG_ROAM_SERVING_REG_RSP_LEN);
        CHECK(std::vector<uint8_t>(buffer, buffer + MSG_ROAM_SERVING_REG_RSP_LEN) == legacy);
    }

    SECTION("Legacy_Form_Means_No_Profile") {
        RoamingMessage out;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, legacy.data(), (uint32_t)legacy.size(), out) == RoamDecode::OK);
        CHECK_FALSE(out.hasUnitProfile);
        CHECK(out.unitProfile.unitCall == RoamUnitCall::NONE);
        CHECK(out.unitProfile.availCheck == RoamAvailCheck::BOTH);
        CHECK(out.unitProfile.prefSetup == RoamPrefSetup::AVAILABILITY_CHECK);
        CHECK_FALSE(out.unitProfile.fullDuplex);
        CHECK_FALSE(out.unitProfile.secure);
    }

    SECTION("Profile_Ranges_And_Lengths") {
        std::vector<uint8_t> bytes = legacy;
        const std::vector<uint8_t> profile = { 0x01U, 0x00U, 0x00U, 0x00U, 0x03U, 0x00U };
        bytes.insert(bytes.end(), profile.begin(), profile.end());

        RoamingMessage out;
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, bytes.data(), (uint32_t)bytes.size(), out) == RoamDecode::OK);
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, bytes.data(), 22U, out) == RoamDecode::MALFORMED_LENGTH);
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, bytes.data(), 26U, out) == RoamDecode::MALFORMED_LENGTH);

        const size_t fields[6U] = { 21U, 22U, 23U, 24U, 25U, 26U };
        const uint8_t bad[6U] = { 0x04U, 0x0BU, 0x02U, 0x02U, 0x00U, 0x02U };
        for (size_t i = 0U; i < 6U; i++) {
            std::vector<uint8_t> b = bytes;
            b[fields[i]] = bad[i];
            CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, b.data(), (uint32_t)b.size(), out) == RoamDecode::OUT_OF_RANGE);
        }

        // only a success carries a profile
        std::vector<uint8_t> failure = bytes;
        failure[14U] = RoamResult::MME_SU_UNKNOWN;
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, failure.data(), (uint32_t)failure.size(), out) == RoamDecode::OUT_OF_RANGE);

        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        msg.suid = SUID{ 0xDEE00U, 0x911U, 0x0F4240U };
        msg.result = RoamResult::MME_SU_UNKNOWN;
        msg.hasUnitProfile = true;
        uint8_t buffer[MSG_ROAM_MAX_LEN];
        CHECK(P25Roaming::encode(msg, buffer, sizeof(buffer)) == 0U);
    }
}

TEST_CASE("P25 roaming login negotiates unit call control compatibly", "[p25][network][roaming][call][codec]")
{
    SECTION("RPTC_Object_Offers_Unit_Call_Only_When_Asked") {
        json::object plain = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 1U);
        CHECK(plain.find("unitCall") == plain.end());

        json::object offer = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 1U, true, true);
        REQUIRE(offer.find("unitCall") != offer.end());
        CHECK(offer["unitCall"].get<uint32_t>() == ROAM_CONFIG_UNIT_CALL_VERSION);

        // the identity-only offer never carries it
        json::object identityOnly = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 1U, false, true);
        CHECK(identityOnly.find("unitCall") == identityOnly.end());

        json::object config;
        config["p25Roaming"].set<json::object>(offer);
        RoamingPeerConfig peer;
        REQUIRE(P25Roaming::parseConfig(config, peer));
        CHECK(peer.unitCall);

        config["p25Roaming"].set<json::object>(plain);
        REQUIRE(P25Roaming::parseConfig(config, peer));
        CHECK_FALSE(peer.unitCall);

        // a later version is an offer (the link uses version 1); 0 is none; a non-numeric value fails the object
        json::object future = plain;
        uint32_t two = 2U;
        future["unitCall"].set<uint32_t>(two);
        config["p25Roaming"].set<json::object>(future);
        REQUIRE(P25Roaming::parseConfig(config, peer));
        CHECK(peer.unitCall);
        json::object none = plain;
        uint32_t zero = 0U;
        none["unitCall"].set<uint32_t>(zero);
        config["p25Roaming"].set<json::object>(none);
        REQUIRE(P25Roaming::parseConfig(config, peer));
        CHECK_FALSE(peer.unitCall);

        json::object wrong = plain;
        std::string text = "1";
        wrong["unitCall"].set<std::string>(text);
        config["p25Roaming"].set<json::object>(wrong);
        CHECK_FALSE(P25Roaming::parseConfig(config, peer));
    }

    SECTION("ACK_Flag_Is_Bit_5_And_Ignored_By_Older_Peers") {
        uint8_t payload[CONFIG_ACK_ROAMING_LEN];
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, true) == 7U);
        CHECK(std::vector<uint8_t>(payload, payload + 7U) == std::vector<uint8_t>({ 0xE0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U }));

        bool capable = false;
        bool unitCall = false;
        uint32_t netId = 0U, sysId = 0U;
        REQUIRE(P25Roaming::decodeConfigAck(payload, sizeof(payload), capable, netId, sysId, &unitCall));
        CHECK(capable);
        CHECK(unitCall);

        // a decoder that does not ask for the flag reads the same identity
        REQUIRE(P25Roaming::decodeConfigAck(payload, sizeof(payload), capable, netId, sysId));
        CHECK(netId == 0xDEE00U);
        CHECK(sysId == 0x13BU);

        const uint8_t legacy[6U] = { 0xC0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU };
        REQUIRE(P25Roaming::decodeConfigAck(legacy, sizeof(legacy), capable, netId, sysId, &unitCall));
        CHECK_FALSE(unitCall);

        // the flag means nothing without roaming
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), false, 0xDEE00U, 0x13BU, true) == 1U);
        CHECK(payload[0U] == 0x80U);
        const uint8_t notCapable[1U] = { 0xA0U };
        REQUIRE(P25Roaming::decodeConfigAck(notCapable, sizeof(notCapable), capable, netId, sysId, &unitCall));
        CHECK_FALSE(capable);
        CHECK_FALSE(unitCall);
    }
}
