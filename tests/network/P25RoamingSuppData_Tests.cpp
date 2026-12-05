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
#include "common/network/roaming/P25RoamingSuppData.h"
#include "common/network/RTPFNEHeader.h"

#include <catch2/catch_test_macros.hpp>

#include <cstring>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    /** @brief Hand-written SD_REQ: e-alarm from $DEE00.$911.$0F4240 to group $DEE00.$222.$1234 with Man-Down set. */
    const std::vector<uint8_t> ALARM_REQ = {
        0x01U, 0x08U, 0x11U, 0x22U, 0x33U, 0x44U,                                   // version, hop, transaction ID
        0x00U, 0x00U, 0x00U, 0x07U,                                                 // tag sequence
        0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U,                                   // tag RFSS $DEE00.$13B RFSS 1
        0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0x42U, 0x40U,                     // source $DEE00.$911.$0F4240
        0x80U,                                                                      // destination flags: group
        0x0DU, 0xEEU, 0x00U, 0x02U, 0x22U, 0x00U, 0x12U, 0x34U,                     // destination group $DEE00.$222.$1234
        0x0DU, 0xEEU, 0x00U, 0x02U, 0x22U, 0x12U, 0x34U,                            // affiliated group $DEE00.$222.$1234
        0x01U, 0x01U,                                                               // e-alarm, role CALLING_HOME
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,                                   // no destination serving RFSS
        0x02U, 0x81U, 0x81U                                                         // two parameter octets (SI-1, SI-2)
    };

    /** @brief Hand-written SD_RSP: successful s-qry answer from $DEE00.$222.$00002A carrying its status. */
    const std::vector<uint8_t> QUERY_RSP = {
        0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x05U,                                   // version, hop, transaction ID
        0x00U, 0x00U, 0x01U, 0x00U,                                                 // tag sequence
        0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x02U,                                   // tag RFSS $DEE00.$13B RFSS 2
        0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0x42U, 0x40U,                     // source $DEE00.$911.$0F4240
        0x00U,                                                                      // destination flags: unit
        0x0DU, 0xEEU, 0x00U, 0x02U, 0x22U, 0x00U, 0x00U, 0x2AU,                     // destination $DEE00.$222.$00002A
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,                            // not affiliated
        0x06U, 0x00U,                                                               // s-qry, SUCCESS
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,                                   // no destination serving RFSS
        0x02U, 0x12U, 0x34U                                                         // status octets
    };

    /** @brief Hand-written SD_INTEREST_REG: $DEE00.$13B RFSS 0 registers interest in group $DEE00.$222.$1234. */
    const std::vector<uint8_t> INTEREST_REG = {
        0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x09U,                                   // version, hop, transaction ID
        0x0DU, 0xEEU, 0x00U, 0x02U, 0x22U, 0x12U, 0x34U,                            // group $DEE00.$222.$1234
        0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U                                    // serving $DEE00.$13B RFSS 0
    };

    /**
     * @brief Builds the message ALARM_REQ encodes.
     * @returns SuppDataMessage Message.
     */
    SuppDataMessage alarmMessage()
    {
        SuppDataMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_SD_REQ;
        msg.txnId = 0x11223344U;
        msg.tagSeq = 7U;
        msg.tagRfss = RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U };
        msg.source = SUID{ 0xDEE00U, 0x911U, 0x0F4240U };
        msg.groupDest = true;
        msg.destGroup = SGID{ 0xDEE00U, 0x222U, 0x1234U };
        msg.affGroup = SGID{ 0xDEE00U, 0x222U, 0x1234U };
        msg.function = SuppDataFunction::EMERG_ALARM;
        msg.targetRole = SuppDataRole::CALLING_HOME;
        msg.paramLen = 2U;
        msg.params[0U] = 0x81U;
        msg.params[1U] = 0x81U;
        return msg;
    }

    /**
     * @brief Decodes a byte vector as a transaction message.
     * @param subFunc Sub-function.
     * @param bytes Message bytes.
     * @param[out] msg Decoded message.
     * @returns RoamDecode::E Decode status.
     */
    RoamDecode::E decodeBytes(uint8_t subFunc, const std::vector<uint8_t>& bytes, SuppDataMessage& msg)
    {
        return P25RoamingSuppData::decode(subFunc, bytes.data(), (uint32_t)bytes.size(), msg);
    }
}

TEST_CASE("P25 roaming supplementary data classifiers", "[p25][network][roaming][sd][codec]")
{
    for (uint32_t subFunc = 0x60U; subFunc <= 0x6FU; subFunc++) {
        CHECK(P25RoamingSuppData::isSuppDataMessage((uint8_t)subFunc, nullptr, 0U));
    }
    CHECK_FALSE(P25RoamingSuppData::isSuppDataMessage(0x5FU, nullptr, 0U));
    CHECK_FALSE(P25RoamingSuppData::isSuppDataMessage(0x70U, nullptr, 0U));

    // a general response is ours only when it rejects a supplementary data request
    uint8_t gen[MSG_ROAM_GEN_RSP_LEN] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x01U, 0x60U, 0x1CU };
    CHECK(P25RoamingSuppData::isSuppDataMessage(NET_SUBFUNC::ROAM_GEN_RSP, gen, MSG_ROAM_GEN_RSP_LEN));
    gen[6U] = NET_SUBFUNC::ROAM_CALL_SETUP;
    CHECK_FALSE(P25RoamingSuppData::isSuppDataMessage(NET_SUBFUNC::ROAM_GEN_RSP, gen, MSG_ROAM_GEN_RSP_LEN));

    CHECK(P25RoamingSuppData::isResponseResult(SuppDataResult::SUCCESS));
    CHECK(P25RoamingSuppData::isResponseResult(SuppDataResult::SDE_RESPONSE_TIMEOUT));
    CHECK(P25RoamingSuppData::isResponseResult(SuppDataResult::SDE_UNSUCCESSFUL_FWD));
    CHECK_FALSE(P25RoamingSuppData::isResponseResult(SuppDataResult::SDE_CALLING_NR));

    // addressing per BACD Table 1
    CHECK(P25RoamingSuppData::groupAddressable(SuppDataFunction::EMERG_ALARM));
    CHECK_FALSE(P25RoamingSuppData::unitAddressable(SuppDataFunction::EMERG_ALARM));
    CHECK(P25RoamingSuppData::groupAddressable(SuppDataFunction::SHORT_MESSAGE));
    CHECK(P25RoamingSuppData::unitAddressable(SuppDataFunction::SHORT_MESSAGE));
    CHECK_FALSE(P25RoamingSuppData::groupAddressable(SuppDataFunction::CALL_ALERT));
    CHECK_FALSE(P25RoamingSuppData::groupAddressable(SuppDataFunction::RADIO_INHIBIT));
    CHECK_FALSE(P25RoamingSuppData::isKnownFunction(0x00U));
    CHECK_FALSE(P25RoamingSuppData::isKnownFunction(0x0FU));
}

TEST_CASE("P25 roaming supplementary data codec known-answer bytes", "[p25][network][roaming][sd][codec]")
{
    SECTION("group request with Man-Down special information") {
        uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
        const uint32_t len = P25RoamingSuppData::encode(alarmMessage(), buffer, MSG_ROAM_SD_MAX_LEN);
        REQUIRE(len == ALARM_REQ.size());
        CHECK(std::vector<uint8_t>(buffer, buffer + len) == ALARM_REQ);

        SuppDataMessage msg;
        REQUIRE(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, ALARM_REQ, msg) == RoamDecode::OK);
        CHECK(msg.txnId == 0x11223344U);
        CHECK(msg.tagSeq == 7U);
        CHECK(msg.tagRfss == RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U });
        CHECK(msg.source == SUID{ 0xDEE00U, 0x911U, 0x0F4240U });
        CHECK(msg.groupDest);
        CHECK(msg.destGroup == SGID{ 0xDEE00U, 0x222U, 0x1234U });
        CHECK(msg.affGroup == SGID{ 0xDEE00U, 0x222U, 0x1234U });
        CHECK(msg.function == SuppDataFunction::EMERG_ALARM);
        CHECK(msg.targetRole == SuppDataRole::CALLING_HOME);
        REQUIRE(msg.paramLen == 2U);
        CHECK(msg.params[0U] == 0x81U);
        CHECK(msg.params[1U] == 0x81U);
    }

    SECTION("group emergency cancel request carries no parameters") {
        // hand-assembled: e-gcan from $DEE00.$911.$0F4240 to group $DEE00.$222.$1234, role calling serving
        const std::vector<uint8_t> gcan = {
            0x01U, 0x08U, 0x00U, 0x00U, 0x01U, 0x02U,                               // version, hop, transaction ID
            0x00U, 0x00U, 0x00U, 0x09U,                                             // tag sequence
            0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U,                               // tag RFSS $DEE00.$13B RFSS 1
            0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0x42U, 0x40U,                 // source $DEE00.$911.$0F4240
            0x80U,                                                                  // destination flags: group
            0x0DU, 0xEEU, 0x00U, 0x02U, 0x22U, 0x00U, 0x12U, 0x34U,                 // destination group $DEE00.$222.$1234
            0x0DU, 0xEEU, 0x00U, 0x02U, 0x22U, 0x12U, 0x34U,                        // affiliated group $DEE00.$222.$1234
            0x03U, 0x00U,                                                           // e-gcan, role CALLING_SERVING
            0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,                               // no destination serving RFSS
            0x00U                                                                   // no parameter octets
        };

        SuppDataMessage in;
        in.subFunc = NET_SUBFUNC::ROAM_SD_REQ;
        in.txnId = 0x00000102U;
        in.tagSeq = 9U;
        in.tagRfss = RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U };
        in.source = SUID{ 0xDEE00U, 0x911U, 0x0F4240U };
        in.groupDest = true;
        in.destGroup = SGID{ 0xDEE00U, 0x222U, 0x1234U };
        in.affGroup = SGID{ 0xDEE00U, 0x222U, 0x1234U };
        in.function = SuppDataFunction::GROUP_EMERG_CANCEL;
        in.targetRole = SuppDataRole::CALLING_SERVING;

        uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
        const uint32_t len = P25RoamingSuppData::encode(in, buffer, MSG_ROAM_SD_MAX_LEN);
        REQUIRE(len == gcan.size());
        CHECK(std::vector<uint8_t>(buffer, buffer + len) == gcan);

        SuppDataMessage msg;
        REQUIRE(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, gcan, msg) == RoamDecode::OK);
        CHECK(msg.function == SuppDataFunction::GROUP_EMERG_CANCEL);
        CHECK(msg.groupDest);
        CHECK(msg.destGroup == SGID{ 0xDEE00U, 0x222U, 0x1234U });
        CHECK(msg.paramLen == 0U);

        // e-gcan takes no parameter octets and is never addressed to a unit
        std::vector<uint8_t> withParam = gcan;
        withParam.back() = 0x01U;
        withParam.push_back(0x00U);
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, withParam, msg) != RoamDecode::OK);
        std::vector<uint8_t> toUnit = gcan;
        toUnit[24U] = 0x00U;
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, toUnit, msg) != RoamDecode::OK);
    }

    SECTION("successful status query answer") {
        SuppDataMessage msg;
        REQUIRE(decodeBytes(NET_SUBFUNC::ROAM_SD_RSP, QUERY_RSP, msg) == RoamDecode::OK);
        CHECK_FALSE(msg.groupDest);
        CHECK(msg.destUnit == SUID{ 0xDEE00U, 0x222U, 0x00002AU });
        CHECK(msg.function == SuppDataFunction::STATUS_QUERY);
        CHECK(msg.result == SuppDataResult::SUCCESS);
        REQUIRE(msg.paramLen == 2U);
        CHECK(msg.params[0U] == 0x12U);
        CHECK(msg.params[1U] == 0x34U);

        uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
        const uint32_t len = P25RoamingSuppData::encode(msg, buffer, MSG_ROAM_SD_MAX_LEN);
        CHECK(std::vector<uint8_t>(buffer, buffer + len) == QUERY_RSP);
    }

    SECTION("enhanced radio unit monitor carries eleven parameter octets") {
        SuppDataMessage in;
        in.subFunc = NET_SUBFUNC::ROAM_SD_REQ;
        in.tagRfss = RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U };
        in.source = SUID{ 0xDEE00U, 0x13BU, 0x000001U };
        in.destUnit = SUID{ 0xDEE00U, 0x911U, 0x0F4240U };
        in.function = SuppDataFunction::RADIO_UNIT_MONITOR;
        in.paramLen = 11U;
        for (uint8_t i = 0U; i < 11U; i++) {
            in.params[i] = (uint8_t)(0xA0U + i);
        }

        uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
        const uint32_t len = P25RoamingSuppData::encode(in, buffer, MSG_ROAM_SD_MAX_LEN);
        REQUIRE(len == MSG_ROAM_SD_MAX_LEN);
        CHECK(buffer[48U] == 11U);
        CHECK(buffer[59U] == 0xAAU);

        SuppDataMessage out;
        REQUIRE(P25RoamingSuppData::decode(NET_SUBFUNC::ROAM_SD_REQ, buffer, len, out) == RoamDecode::OK);
        CHECK(std::memcmp(out.params, in.params, 11U) == 0);

        // the buffer must hold the whole message
        CHECK(P25RoamingSuppData::encode(in, buffer, MSG_ROAM_SD_MAX_LEN - 1U) == 0U);
    }

    SECTION("interest registration and its answer") {
        SuppDataInterestMessage reg;
        reg.subFunc = NET_SUBFUNC::ROAM_SD_INTEREST_REG;
        reg.txnId = 9U;
        reg.sgid = SGID{ 0xDEE00U, 0x222U, 0x1234U };
        reg.serving = RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U };

        uint8_t buffer[MSG_ROAM_SD_INTEREST_REG_RSP_LEN];
        uint32_t len = P25RoamingSuppData::encodeInterest(reg, buffer, sizeof(buffer));
        REQUIRE(len == INTEREST_REG.size());
        CHECK(std::vector<uint8_t>(buffer, buffer + len) == INTEREST_REG);

        SuppDataInterestMessage dec;
        REQUIRE(P25RoamingSuppData::decodeInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG, INTEREST_REG.data(), (uint32_t)INTEREST_REG.size(), dec) ==
            RoamDecode::OK);
        CHECK(dec.subFunc == NET_SUBFUNC::ROAM_SD_INTEREST_REG);
        CHECK(dec.version == 1U);
        CHECK(dec.hopCount == 8U);
        CHECK(dec.txnId == 9U);
        CHECK(dec.sgid == SGID{ 0xDEE00U, 0x222U, 0x1234U });
        CHECK(dec.serving == RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U });

        std::vector<uint8_t> rspBytes = INTEREST_REG;
        rspBytes.insert(rspBytes.end(), { 0x00U, 0x00U, 0x00U, 0x46U, 0x50U });
        SuppDataInterestMessage rsp;
        REQUIRE(P25RoamingSuppData::decodeInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP, rspBytes.data(), (uint32_t)rspBytes.size(), rsp) ==
            RoamDecode::OK);
        CHECK(rsp.result == SuppDataInterestResult::SUCCESS);
        CHECK(rsp.expires == 18000U);
        CHECK(rsp.sgid == reg.sgid);
        CHECK(rsp.serving == reg.serving);

        len = P25RoamingSuppData::encodeInterest(rsp, buffer, sizeof(buffer));
        CHECK(std::vector<uint8_t>(buffer, buffer + len) == rspBytes);
    }

    SECTION("interest deregistration and its answer") {
        // hand-assembled: version 1, hop count 7, txnId $0000000A, group $DEE00.$222.$1234, serving $DEE00.$13B RFSS 0
        const std::vector<uint8_t> dereg = {
            0x01U, 0x07U, 0x00U, 0x00U, 0x00U, 0x0AU,
            0x0DU, 0xEEU, 0x00U, 0x02U, 0x22U, 0x12U, 0x34U,
            0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U
        };
        // the answer adds the result octet: MME_OBJ_NOT_REG_AT_SERV
        std::vector<uint8_t> deregRsp = dereg;
        deregRsp.push_back(0x57U);

        SuppDataInterestMessage dec;
        REQUIRE(P25RoamingSuppData::decodeInterest(NET_SUBFUNC::ROAM_SD_INTEREST_DEREG, dereg.data(), (uint32_t)dereg.size(), dec) ==
            RoamDecode::OK);
        CHECK(dec.subFunc == NET_SUBFUNC::ROAM_SD_INTEREST_DEREG);
        CHECK(dec.version == 1U);
        CHECK(dec.hopCount == 7U);
        CHECK(dec.txnId == 0x0000000AU);
        CHECK(dec.sgid == SGID{ 0xDEE00U, 0x222U, 0x1234U });
        CHECK(dec.serving == RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U });

        SuppDataInterestMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_SD_INTEREST_DEREG;
        msg.hopCount = 7U;
        msg.txnId = 0x0000000AU;
        msg.sgid = SGID{ 0xDEE00U, 0x222U, 0x1234U };
        msg.serving = RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U };

        uint8_t buffer[MSG_ROAM_SD_INTEREST_REG_RSP_LEN];
        uint32_t len = P25RoamingSuppData::encodeInterest(msg, buffer, sizeof(buffer));
        CHECK(std::vector<uint8_t>(buffer, buffer + len) == dereg);

        msg.subFunc = NET_SUBFUNC::ROAM_SD_INTEREST_DEREG_RSP;
        msg.result = SuppDataInterestResult::MME_OBJ_NOT_REG_AT_SERV;
        len = P25RoamingSuppData::encodeInterest(msg, buffer, sizeof(buffer));
        CHECK(std::vector<uint8_t>(buffer, buffer + len) == deregRsp);
    }
}

TEST_CASE("P25 roaming supplementary data decoder rejects truncation and out-of-range fields", "[p25][network][roaming][sd][codec]")
{
    SuppDataMessage msg;
    msg.function = 0xEEU;

    SECTION("truncated, padded or misstated lengths") {
        for (uint32_t len = 0U; len < ALARM_REQ.size(); len++) {
            CHECK(P25RoamingSuppData::decode(NET_SUBFUNC::ROAM_SD_REQ, ALARM_REQ.data(), len, msg) == RoamDecode::MALFORMED_LENGTH);
        }

        std::vector<uint8_t> padded = ALARM_REQ;
        padded.push_back(0x00U);
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, padded, msg) == RoamDecode::MALFORMED_LENGTH);

        std::vector<uint8_t> tooMany = ALARM_REQ;
        tooMany[48U] = 12U;
        tooMany.resize(MSG_ROAM_SD_FIXED_LEN + 12U, 0x00U);
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, tooMany, msg) == RoamDecode::MALFORMED_LENGTH);
        CHECK(P25RoamingSuppData::decode(NET_SUBFUNC::ROAM_SD_REQ, nullptr, 51U, msg) == RoamDecode::MALFORMED_LENGTH);
        CHECK(msg.function == 0xEEU);
    }

    SECTION("version, sub-function, flags and reserved byte") {
        std::vector<uint8_t> bytes = ALARM_REQ;
        bytes[0U] = 0x02U;
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, bytes, msg) == RoamDecode::BAD_VERSION);
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_INTEREST_REG, ALARM_REQ, msg) == RoamDecode::UNKNOWN_SUBFUNC);

        bytes = ALARM_REQ;
        bytes[24U] = 0xC0U;
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, bytes, msg) == RoamDecode::OUT_OF_RANGE);

        bytes = ALARM_REQ;
        bytes[30U] = 0x01U;
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, bytes, msg) == RoamDecode::OUT_OF_RANGE);
        CHECK(msg.function == 0xEEU);
    }

    SECTION("identities") {
        std::vector<uint8_t> bytes = ALARM_REQ;
        bytes[13U] = 0x00U;
        bytes[14U] = 0x00U;
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, bytes, msg) == RoamDecode::OUT_OF_RANGE);

        bytes = ALARM_REQ;
        bytes[21U] = 0x00U;
        bytes[22U] = 0x00U;
        bytes[23U] = 0x00U;
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, bytes, msg) == RoamDecode::OUT_OF_RANGE);

        // an affiliated group is all zero or fully qualified
        bytes = ALARM_REQ;
        bytes[38U] = 0x00U;
        bytes[39U] = 0x00U;
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, bytes, msg) == RoamDecode::OUT_OF_RANGE);
    }

    SECTION("function, addressing, role and parameter counts") {
        std::vector<uint8_t> bytes = ALARM_REQ;
        bytes[40U] = 0x0FU;
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, bytes, msg) == RoamDecode::OUT_OF_RANGE);

        // call alert is unit-only; emergency alarm group-only
        bytes = ALARM_REQ;
        bytes[40U] = SuppDataFunction::CALL_ALERT;
        bytes[48U] = 0x00U;
        bytes.resize(MSG_ROAM_SD_FIXED_LEN);
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, bytes, msg) == RoamDecode::OUT_OF_RANGE);

        SuppDataMessage unitAlarm = alarmMessage();
        unitAlarm.groupDest = false;
        unitAlarm.destUnit = SUID{ 0xDEE00U, 0x222U, 0x00002AU };
        uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
        CHECK(P25RoamingSuppData::encode(unitAlarm, buffer, MSG_ROAM_SD_MAX_LEN) == 0U);

        bytes = ALARM_REQ;
        bytes[41U] = 0x04U;
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, bytes, msg) == RoamDecode::OUT_OF_RANGE);

        // an alarm takes zero or two parameter octets
        bytes = ALARM_REQ;
        bytes[48U] = 0x01U;
        bytes.resize(MSG_ROAM_SD_FIXED_LEN + 1U);
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_REQ, bytes, msg) == RoamDecode::OUT_OF_RANGE);

        SuppDataMessage plain = alarmMessage();
        plain.paramLen = 0U;
        CHECK(P25RoamingSuppData::encode(plain, buffer, MSG_ROAM_SD_MAX_LEN) == MSG_ROAM_SD_FIXED_LEN);

        CHECK(P25RoamingSuppData::requestParamsValid(SuppDataFunction::RADIO_UNIT_MONITOR, 1U));
        CHECK(P25RoamingSuppData::requestParamsValid(SuppDataFunction::RADIO_UNIT_MONITOR, 2U));
        CHECK_FALSE(P25RoamingSuppData::requestParamsValid(SuppDataFunction::RADIO_UNIT_MONITOR, 3U));
        CHECK(P25RoamingSuppData::requestParamsValid(SuppDataFunction::RADIO_UNIT_MONITOR, 11U));
        CHECK_FALSE(P25RoamingSuppData::requestParamsValid(SuppDataFunction::CALL_ALERT, 1U));
        CHECK(P25RoamingSuppData::requestParamsValid(SuppDataFunction::INDIV_REGROUP, 6U));
        CHECK_FALSE(P25RoamingSuppData::responseParamsValid(SuppDataFunction::STATUS_QUERY, 0U));
    }

    SECTION("results") {
        std::vector<uint8_t> bytes = QUERY_RSP;
        bytes[41U] = 0x22U;
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_RSP, bytes, msg) == RoamDecode::OUT_OF_RANGE);

        // an error carries no response parameters
        bytes = QUERY_RSP;
        bytes[41U] = SuppDataResult::SDE_UNSUCCESSFUL_FWD;
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_RSP, bytes, msg) == RoamDecode::OUT_OF_RANGE);
        bytes[48U] = 0x00U;
        bytes.resize(MSG_ROAM_SD_FIXED_LEN);
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_RSP, bytes, msg) == RoamDecode::OK);
        CHECK(msg.result == SuppDataResult::SDE_UNSUCCESSFUL_FWD);

        // obsolete codes are still accepted
        bytes[41U] = SuppDataResult::SDE_OBSOLETE_GROUP_UNKNOWN;
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_SRSP, bytes, msg) == RoamDecode::OK);

        // a response names no destination serving RFSS
        bytes[44U] = 0x01U;
        CHECK(decodeBytes(NET_SUBFUNC::ROAM_SD_RSP, bytes, msg) == RoamDecode::OUT_OF_RANGE);
    }

    SECTION("interest messages") {
        SuppDataInterestMessage out;
        REQUIRE(P25RoamingSuppData::decodeInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG, INTEREST_REG.data(), (uint32_t)INTEREST_REG.size(), out) ==
            RoamDecode::OK);
        CHECK(P25RoamingSuppData::decodeInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG, INTEREST_REG.data(), 18U, out) == RoamDecode::MALFORMED_LENGTH);

        std::vector<uint8_t> bytes = INTEREST_REG;
        bytes[11U] = 0x00U;
        bytes[12U] = 0x00U;
        CHECK(P25RoamingSuppData::decodeInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG, bytes.data(), (uint32_t)bytes.size(), out) ==
            RoamDecode::OUT_OF_RANGE);

        // a failed registration states no lifetime; a successful one states one
        bytes = INTEREST_REG;
        bytes.insert(bytes.end(), { 0x2EU, 0x00U, 0x00U, 0x00U, 0x01U });
        CHECK(P25RoamingSuppData::decodeInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP, bytes.data(), (uint32_t)bytes.size(), out) ==
            RoamDecode::OUT_OF_RANGE);
        bytes[19U] = 0x00U;
        bytes[23U] = 0x00U;
        CHECK(P25RoamingSuppData::decodeInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP, bytes.data(), (uint32_t)bytes.size(), out) ==
            RoamDecode::OUT_OF_RANGE);

        bytes = INTEREST_REG;
        bytes.push_back(SuppDataInterestResult::MME_OBJ_NOT_REG_AT_SERV);
        CHECK(P25RoamingSuppData::decodeInterest(NET_SUBFUNC::ROAM_SD_INTEREST_DEREG_RSP, bytes.data(), (uint32_t)bytes.size(), out) ==
            RoamDecode::OK);
        bytes[19U] = SuppDataInterestResult::MME_OBJECT_UNKNOWN;
        CHECK(P25RoamingSuppData::decodeInterest(NET_SUBFUNC::ROAM_SD_INTEREST_DEREG_RSP, bytes.data(), (uint32_t)bytes.size(), out) ==
            RoamDecode::OUT_OF_RANGE);
    }
}
