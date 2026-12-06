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
#include "common/network/RTPFNEHeader.h"

#include <catch2/catch_test_macros.hpp>

#include <cstring>
#include <string>
#include <vector>

using namespace network;
using namespace network::roaming;

TEST_CASE("P25 roaming identity helpers", "[p25][network][roaming][suid]")
{
    SECTION("SUID_Packs_As_WACN_SysID_UnitID") {
        const SUID suid = { 0xDEE00U, 0x911U, 0x0F4240U };
        CHECK(suid.pack() == 0x00DEE009110F4240ULL);

        const SUID max = { 0xFFFFFU, 0xFFFU, 0xFFFFFFU };
        CHECK(max.pack() == 0x00FFFFFFFFFFFFFFULL);

        const SUID zero = { 0U, 0U, 0U };
        CHECK(zero.pack() == 0ULL);

        const SUID unpacked = SUID::unpack(0x00DEE009110F4240ULL);
        CHECK(unpacked.netId == 0xDEE00U);
        CHECK(unpacked.sysId == 0x911U);
        CHECK(unpacked.unitId == 0x0F4240U);
        CHECK(unpacked == suid);
    }

    SECTION("Ranges_Are_Validated") {
        CHECK(SUID::validSystem(0U, 0U));
        CHECK(SUID::validSystem(0xFFFFFU, 0xFFFU));
        CHECK_FALSE(SUID::validSystem(0x100000U, 0x001U));
        CHECK_FALSE(SUID::validSystem(0x00001U, 0x1000U));

        CHECK(SUID::validIdentity(0xDEE00U, 0x911U));
        CHECK(SUID::validIdentity(0xFFFFFU, 0xFFFU));
        CHECK_FALSE(SUID::validIdentity(0U, 0x911U));
        CHECK_FALSE(SUID::validIdentity(0xDEE00U, 0U));
        CHECK_FALSE(SUID::validIdentity(0x100000U, 0x001U));
        CHECK_FALSE(SUID::validIdentity(0x00001U, 0x1000U));

        CHECK(SUID{ 0xDEE00U, 0x911U, 0xFFFFFFU }.valid());
        CHECK_FALSE(SUID{ 0xDEE00U, 0x911U, 0x1000000U }.valid());
        CHECK_FALSE(SUID{ 0x100000U, 0x911U, 1U }.valid());

        CHECK(RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U }.valid());
        CHECK_FALSE(RfssIdentity{ 0xDEE00U, 0x1000U, 0x01U }.valid());
    }
}

namespace {
    /**
     * @brief Builds a ROAMING message with the shared test header, SUID and serving RFSS.
     * @param subFunc ROAMING sub-function.
     * @returns RoamingMessage Message with test values.
     */
    RoamingMessage baseMessage(uint8_t subFunc)
    {
        RoamingMessage msg;
        msg.subFunc = subFunc;
        msg.version = ROAM_VERSION;
        msg.hopCount = 8U;
        msg.txnId = 0x12345678U;
        msg.suid = SUID{ 0xDEE00U, 0x911U, 0x0F4240U };
        msg.serving = RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U };
        return msg;
    }

    /**
     * @brief Encodes a ROAMING message.
     * @param msg Message to encode.
     * @returns std::vector<uint8_t> Encoded bytes (empty when the codec refused the message).
     */
    std::vector<uint8_t> encodeMessage(const RoamingMessage& msg)
    {
        uint8_t buffer[MSG_ROAM_MAX_LEN];
        ::memset(buffer, 0xA5U, sizeof(buffer));
        const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
        return std::vector<uint8_t>(buffer, buffer + length);
    }

    /**
     * @brief Concatenates byte groups.
     * @param groups Byte groups.
     * @returns std::vector<uint8_t> Concatenated bytes.
     */
    std::vector<uint8_t> bytes(std::initializer_list<std::vector<uint8_t>> groups)
    {
        std::vector<uint8_t> out;
        for (const auto& group : groups) {
            out.insert(out.end(), group.begin(), group.end());
        }
        return out;
    }

    const std::vector<uint8_t> HDR = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U };
    const std::vector<uint8_t> SUID_BYTES = { 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0x42U, 0x40U };
    const std::vector<uint8_t> RFSS_BYTES = { 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U };
} // namespace

TEST_CASE("P25 roaming message codec", "[p25][network][roaming][codec]")
{
    SECTION("Requests_Are_Even_And_Unassigned_Subfunctions_Have_No_Length") {
        CHECK(P25Roaming::messageLength(0x16U) == 0U);
        CHECK(P25Roaming::messageLength(0x1FU) == 0U);

        CHECK(P25Roaming::isRequest(NET_SUBFUNC::ROAM_SERVING_REG));
        CHECK(P25Roaming::isRequest(0x10U));
        CHECK_FALSE(P25Roaming::isRequest(NET_SUBFUNC::ROAM_SERVING_REG_RSP));
        CHECK_FALSE(P25Roaming::isRequest(NET_SUBFUNC::ROAM_GEN_RSP));
    }

    SECTION("Known_Answer_Vectors") {
        RoamingMessage msg = baseMessage(NET_SUBFUNC::ROAM_SERVING_REG);
        msg.presence = RoamPresence::CONFIRMED;
        CHECK(encodeMessage(msg) == bytes({ HDR, SUID_BYTES, RFSS_BYTES, { 0x01U } }));

        msg = baseMessage(NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        msg.result = RoamResult::SUCCESS;
        msg.expires = 18000U;
        msg.access = RoamAccess::FULL;
        msg.flags = 0x00U;
        CHECK(encodeMessage(msg) == bytes({ HDR, SUID_BYTES, { 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x01U, 0x00U } }));

        msg.flags = ROAM_FLAG_RADIO_INHIBITED;
        CHECK(encodeMessage(msg) == bytes({ HDR, SUID_BYTES, { 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x01U, 0x80U } }));

        msg = baseMessage(NET_SUBFUNC::ROAM_SERVING_DEREG);
        CHECK(encodeMessage(msg) == bytes({ HDR, SUID_BYTES, RFSS_BYTES }));

        msg = baseMessage(NET_SUBFUNC::ROAM_SERVING_DEREG_RSP);
        msg.result = RoamResult::MME_OBJ_NOT_REG_AT_SERV;
        CHECK(encodeMessage(msg) == bytes({ HDR, SUID_BYTES, { 0x57U } }));

        msg = baseMessage(NET_SUBFUNC::ROAM_HOME_DEREG);
        msg.qualifier = RoamQualifier::NON_ROAMED;
        CHECK(encodeMessage(msg) == bytes({ HDR, SUID_BYTES, { 0x01U } }));

        msg = baseMessage(NET_SUBFUNC::ROAM_HOME_DEREG_RSP);
        msg.result = RoamResult::MME_SU_UNKNOWN;
        CHECK(encodeMessage(msg) == bytes({ HDR, SUID_BYTES, { 0x22U } }));

        msg = baseMessage(NET_SUBFUNC::ROAM_QUERY);
        msg.queryType = RoamQueryType::FORCED;
        CHECK(encodeMessage(msg) == bytes({ HDR, SUID_BYTES, { 0x01U } }));

        msg = baseMessage(NET_SUBFUNC::ROAM_QUERY_RSP);
        msg.result = RoamResult::SUCCESS;
        msg.interested = 1U;
        CHECK(encodeMessage(msg) == bytes({ HDR, SUID_BYTES, { 0x00U, 0x01U } }));

        msg.result = RoamResult::MME_PROCESSING_HOME_QUERY;
        CHECK(encodeMessage(msg) == bytes({ HDR, SUID_BYTES, { 0x55U, 0x01U } }));

        msg = baseMessage(NET_SUBFUNC::ROAM_QUERY);
        msg.queryType = RoamQueryType::CONFIRMED;
        CHECK(encodeMessage(msg) == bytes({ HDR, SUID_BYTES, { 0x02U } }));

        msg = baseMessage(NET_SUBFUNC::ROAM_GEN_RSP);
        msg.rejectedSubFunc = 0x10U;
        msg.result = RoamResult::GEN_PROC_UNSUPPORTED;
        CHECK(encodeMessage(msg) == std::vector<uint8_t>({ 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x10U, 0x1CU }));
    }

    SECTION("Decode_Reads_The_Known_Answer_Vectors") {
        const std::vector<uint8_t> reg = bytes({ HDR, SUID_BYTES, RFSS_BYTES, { 0x01U } });
        RoamingMessage msg;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG, reg.data(), (uint32_t)reg.size(), msg) == RoamDecode::OK);
        CHECK(msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG);
        CHECK(msg.version == 1U);
        CHECK(msg.hopCount == 8U);
        CHECK(msg.txnId == 0x12345678U);
        CHECK(msg.suid == SUID{ 0xDEE00U, 0x911U, 0x0F4240U });
        CHECK(msg.serving == RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U });
        CHECK(msg.presence == RoamPresence::CONFIRMED);

        const std::vector<uint8_t> rsp = bytes({ HDR, SUID_BYTES, { 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x02U, 0x80U } });
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, rsp.data(), (uint32_t)rsp.size(), msg) == RoamDecode::OK);
        CHECK(msg.result == RoamResult::SUCCESS);
        CHECK(msg.expires == 18000U);
        CHECK(msg.access == RoamAccess::EMERGENCY_ONLY);
        CHECK(msg.flags == ROAM_FLAG_RADIO_INHIBITED);

        const std::vector<uint8_t> qrsp = bytes({ HDR, SUID_BYTES, { 0x22U, 0x00U } });
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_QUERY_RSP, qrsp.data(), (uint32_t)qrsp.size(), msg) == RoamDecode::OK);
        CHECK(msg.result == RoamResult::MME_SU_UNKNOWN);
        CHECK(msg.interested == 0U);

        // the provisional answer to a Confirmed query takes the same layout: result $55, interested 1
        const std::vector<uint8_t> qprov = bytes({ HDR, SUID_BYTES, { 0x55U, 0x01U } });
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_QUERY_RSP, qprov.data(), (uint32_t)qprov.size(), msg) == RoamDecode::OK);
        CHECK(msg.result == RoamResult::MME_PROCESSING_HOME_QUERY);
        CHECK(msg.interested == 1U);

        const std::vector<uint8_t> gen = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x10U, 0x1CU };
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_GEN_RSP, gen.data(), (uint32_t)gen.size(), msg) == RoamDecode::OK);
        CHECK(msg.rejectedSubFunc == 0x10U);
        CHECK(msg.result == RoamResult::GEN_PROC_UNSUPPORTED);

        // the remaining five sub-functions (header, SUID $DEE00.$911.0F4240, body)
        const std::vector<uint8_t> sdereg = bytes({ { 0x01U, 0x07U, 0x00U, 0x00U, 0x00U, 0x2AU }, SUID_BYTES, RFSS_BYTES });
        RoamingMessage d1;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_DEREG, sdereg.data(), (uint32_t)sdereg.size(), d1) == RoamDecode::OK);
        CHECK(d1.subFunc == NET_SUBFUNC::ROAM_SERVING_DEREG);
        CHECK(d1.hopCount == 7U);
        CHECK(d1.txnId == 0x0000002AU);
        CHECK(d1.suid == SUID{ 0xDEE00U, 0x911U, 0x0F4240U });
        CHECK(d1.serving == RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U });

        const std::vector<uint8_t> sderegRsp = bytes({ HDR, SUID_BYTES, { 0x57U } });
        RoamingMessage d2;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_DEREG_RSP, sderegRsp.data(), (uint32_t)sderegRsp.size(), d2) == RoamDecode::OK);
        CHECK(d2.txnId == 0x12345678U);
        CHECK(d2.suid == SUID{ 0xDEE00U, 0x911U, 0x0F4240U });
        CHECK(d2.result == RoamResult::MME_OBJ_NOT_REG_AT_SERV);

        const std::vector<uint8_t> hdereg = bytes({ HDR, SUID_BYTES, { 0x01U } });
        RoamingMessage d3;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_HOME_DEREG, hdereg.data(), (uint32_t)hdereg.size(), d3) == RoamDecode::OK);
        CHECK(d3.suid == SUID{ 0xDEE00U, 0x911U, 0x0F4240U });
        CHECK(d3.qualifier == RoamQualifier::NON_ROAMED);

        const std::vector<uint8_t> hderegRsp = bytes({ HDR, SUID_BYTES, { 0x22U } });
        RoamingMessage d4;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_HOME_DEREG_RSP, hderegRsp.data(), (uint32_t)hderegRsp.size(), d4) == RoamDecode::OK);
        CHECK(d4.suid == SUID{ 0xDEE00U, 0x911U, 0x0F4240U });
        CHECK(d4.result == RoamResult::MME_SU_UNKNOWN);

        const std::vector<uint8_t> query = bytes({ { 0x01U, 0x01U, 0xFFU, 0xFFU, 0xFFU, 0xFFU }, SUID_BYTES, { 0x01U } });
        RoamingMessage d5;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_QUERY, query.data(), (uint32_t)query.size(), d5) == RoamDecode::OK);
        CHECK(d5.hopCount == 1U);
        CHECK(d5.txnId == 0xFFFFFFFFU);
        CHECK(d5.suid == SUID{ 0xDEE00U, 0x911U, 0x0F4240U });
        CHECK(d5.queryType == RoamQueryType::FORCED);
    }

    SECTION("Serving_Registration_Response_Rejects_Undefined_Access_And_Flags") {
        // access is 0 none / 1 full / 2 emergency only; only flags bit 7 (radio inhibited) is defined
        RoamingMessage msg;
        for (uint8_t access : { 0x00U, 0x02U }) {
            INFO("access " << (uint32_t)access);
            const std::vector<uint8_t> ok = bytes({ HDR, SUID_BYTES, { 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, access, 0x80U } });
            CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ok.data(), (uint32_t)ok.size(), msg) == RoamDecode::OK);
        }

        for (uint8_t access : { 0x03U, 0xFFU }) {
            INFO("access " << (uint32_t)access);
            const std::vector<uint8_t> bad = bytes({ HDR, SUID_BYTES, { 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, access, 0x00U } });
            CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, bad.data(), (uint32_t)bad.size(), msg) == RoamDecode::OUT_OF_RANGE);
        }

        // bits 4 - 0 are reserved; bits 7 - 5 are radio inhibited and the group call permission
        for (uint8_t flags : { 0x01U, 0x10U, 0x81U }) {
            INFO("flags " << (uint32_t)flags);
            const std::vector<uint8_t> bad = bytes({ HDR, SUID_BYTES, { 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x01U, flags } });
            CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, bad.data(), (uint32_t)bad.size(), msg) == RoamDecode::OUT_OF_RANGE);
        }
    }

    SECTION("Truncation_And_Overlength_Are_Malformed_For_Every_Subfunction") {
        // unit, group and host group sub-functions
        const uint8_t subFuncs[21U] = { NET_SUBFUNC::ROAM_SERVING_REG, NET_SUBFUNC::ROAM_SERVING_REG_RSP,
            NET_SUBFUNC::ROAM_SERVING_DEREG, NET_SUBFUNC::ROAM_SERVING_DEREG_RSP, NET_SUBFUNC::ROAM_HOME_DEREG,
            NET_SUBFUNC::ROAM_HOME_DEREG_RSP, NET_SUBFUNC::ROAM_QUERY, NET_SUBFUNC::ROAM_QUERY_RSP, NET_SUBFUNC::ROAM_GEN_RSP,
            NET_SUBFUNC::ROAM_GRP_SERVING_REG, NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG,
            NET_SUBFUNC::ROAM_GRP_SERVING_DEREG_RSP, NET_SUBFUNC::ROAM_GRP_HOME_DEREG, NET_SUBFUNC::ROAM_GRP_HOME_DEREG_RSP,
            NET_SUBFUNC::ROAM_GRP_QUERY, NET_SUBFUNC::ROAM_GRP_QUERY_RSP, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL,
            NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL, NET_SUBFUNC::ROAM_HOST_GRP_STATUS };
        uint8_t buffer[MSG_ROAM_ANY_MAX_LEN + 1U];
        for (uint8_t subFunc : subFuncs) {
            RoamingMessage msg = baseMessage(subFunc);
            msg.sgid = SGID{ 0xDEE00U, 0x911U, 0x0FA1U };
            const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
            REQUIRE(length == P25Roaming::messageLength(subFunc));
            buffer[length] = 0x00U;

            RoamingMessage untouched;
            untouched.txnId = 0xCAFEF00DU;
            for (uint32_t len = 0U; len < length; len++) {
                INFO("subFunc " << (uint32_t)subFunc << " length " << len);
                CHECK(P25Roaming::decode(subFunc, buffer, len, untouched) == RoamDecode::MALFORMED_LENGTH);
            }
            CHECK(P25Roaming::decode(subFunc, buffer, length + 1U, untouched) == RoamDecode::MALFORMED_LENGTH);
            CHECK(untouched.txnId == 0xCAFEF00DU);
            CHECK(P25Roaming::decode(subFunc, nullptr, length, untouched) == RoamDecode::MALFORMED_LENGTH);

            // a short output buffer is refused rather than overrun
            CHECK(P25Roaming::encode(msg, buffer, length - 1U) == 0U);
        }
    }

    SECTION("Zero_Maximum_And_One_Past_Maximum_Identity_Values") {
        RoamingMessage msg = baseMessage(NET_SUBFUNC::ROAM_HOME_DEREG);
        msg.suid = SUID{ 0U, 0U, 0U };
        CHECK(encodeMessage(msg) == bytes({ HDR, { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U }, { 0x00U } }));

        msg.suid = SUID{ 0xFFFFFU, 0xFFFU, 0xFFFFFFU };
        const std::vector<uint8_t> max = encodeMessage(msg);
        CHECK(max == bytes({ HDR, { 0x0FU, 0xFFU, 0xFFU, 0x0FU, 0xFFU, 0xFFU, 0xFFU, 0xFFU }, { 0x00U } }));
        RoamingMessage decoded;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_HOME_DEREG, max.data(), (uint32_t)max.size(), decoded) == RoamDecode::OK);
        CHECK(decoded.suid == SUID{ 0xFFFFFU, 0xFFFU, 0xFFFFFFU });

        msg.suid = SUID{ 0x100000U, 0x001U, 1U };
        CHECK(encodeMessage(msg).empty());
        msg.suid = SUID{ 0x00001U, 0x1000U, 1U };
        CHECK(encodeMessage(msg).empty());
        msg.suid = SUID{ 0x00001U, 0x001U, 0x1000000U };
        CHECK(encodeMessage(msg).empty());

        msg = baseMessage(NET_SUBFUNC::ROAM_SERVING_DEREG);
        msg.serving = RfssIdentity{ 0x100000U, 0x13BU, 1U };
        CHECK(encodeMessage(msg).empty());

        // an out-of-range field leaves the output untouched
        RoamingMessage untouched;
        untouched.txnId = 0xCAFEF00DU;
        untouched.suid = SUID{ 0x00001U, 0x002U, 3U };
        std::vector<uint8_t> wacn = bytes({ HDR, { 0x10U, 0x00U, 0x00U, 0x09U, 0x11U, 0x0FU, 0x42U, 0x40U }, { 0x00U } });
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOME_DEREG, wacn.data(), (uint32_t)wacn.size(), untouched) == RoamDecode::OUT_OF_RANGE);
        std::vector<uint8_t> sys = bytes({ HDR, { 0x0DU, 0xEEU, 0x00U, 0x10U, 0x00U, 0x0FU, 0x42U, 0x40U }, { 0x00U } });
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOME_DEREG, sys.data(), (uint32_t)sys.size(), untouched) == RoamDecode::OUT_OF_RANGE);
        std::vector<uint8_t> rfss = bytes({ HDR, SUID_BYTES, { 0x0DU, 0xEEU, 0x00U, 0x10U, 0x00U, 0x01U } });
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_DEREG, rfss.data(), (uint32_t)rfss.size(), untouched) == RoamDecode::OUT_OF_RANGE);
        const std::vector<uint8_t> access = bytes({ HDR, SUID_BYTES, { 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x03U, 0x00U } });
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, access.data(), (uint32_t)access.size(), untouched) == RoamDecode::OUT_OF_RANGE);
        CHECK(untouched.txnId == 0xCAFEF00DU);
        CHECK(untouched.suid == SUID{ 0x00001U, 0x002U, 3U });
        CHECK(untouched.subFunc == 0U);
    }

    SECTION("Version_And_Unknown_Subfunction") {
        std::vector<uint8_t> v2 = bytes({ { 0x02U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U }, SUID_BYTES, { 0x00U } });
        RoamingMessage msg;
        msg.txnId = 0xCAFEF00DU;
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOME_DEREG, v2.data(), (uint32_t)v2.size(), msg) == RoamDecode::BAD_VERSION);
        CHECK(msg.txnId == 0xCAFEF00DU);                                               // untouched on BAD_VERSION
        CHECK(msg.version == 1U);
        CHECK(msg.suid == SUID());
        CHECK(P25Roaming::decode(0x1EU, v2.data(), (uint32_t)v2.size(), msg) == RoamDecode::UNKNOWN_SUBFUNC);

        uint8_t version = 0U;
        uint8_t hopCount = 0U;
        uint32_t txnId = 0U;
        CHECK(P25Roaming::decodeHeader(HDR.data(), (uint32_t)HDR.size(), version, hopCount, txnId) == RoamDecode::OK);
        CHECK(version == 1U);
        CHECK(hopCount == 8U);
        CHECK(txnId == 0x12345678U);
        CHECK(P25Roaming::decodeHeader(HDR.data(), 5U, version, hopCount, txnId) == RoamDecode::MALFORMED_LENGTH);
    }
}

TEST_CASE("P25 roaming announcement, login and grant codecs", "[p25][network][roaming][codec]")
{
    const SUID suid = { 0xDEE00U, 0x911U, 0x0F4240U };
    const std::vector<uint8_t> unitBytes = { 0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
    const std::vector<uint8_t> affilBytes = { 0x0FU, 0x42U, 0x40U, 0x00U, 0x0FU, 0xA1U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };

    SECTION("Single_Announcements_Known_Bytes") {
        uint8_t buffer[MSG_ANNC_GRP_AFFIL_SUID_LEN];
        SuidAnnouncement entry;
        entry.suid = suid;
        entry.talkgroup = 4001U;

        const uint8_t unitForms[2U] = { NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID };
        for (uint8_t subFunc : unitForms) {
            INFO("subFunc " << (uint32_t)subFunc);
            REQUIRE(P25Roaming::encodeSuidAnnouncement(subFunc, entry, buffer, sizeof(buffer)) == 8U);
            CHECK(std::vector<uint8_t>(buffer, buffer + 8U) == unitBytes);

            SuidAnnouncement decoded;
            REQUIRE(P25Roaming::decodeSuidAnnouncement(subFunc, unitBytes.data(), 8U, decoded));
            CHECK(decoded.suid == suid);
            CHECK(decoded.talkgroup == 0U);
            for (uint32_t len = 0U; len < 8U; len++) {
                CHECK_FALSE(P25Roaming::decodeSuidAnnouncement(subFunc, unitBytes.data(), len, decoded));
            }
            const std::vector<uint8_t> longer = bytes({ unitBytes, { 0x00U } });
            CHECK_FALSE(P25Roaming::decodeSuidAnnouncement(subFunc, longer.data(), 9U, decoded));
        }

        REQUIRE(P25Roaming::encodeSuidAnnouncement(NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID, entry, buffer, sizeof(buffer)) == 11U);
        CHECK(std::vector<uint8_t>(buffer, buffer + 11U) == affilBytes);
        SuidAnnouncement decoded;
        REQUIRE(P25Roaming::decodeSuidAnnouncement(NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID, affilBytes.data(), 11U, decoded));
        CHECK(decoded.suid == suid);
        CHECK(decoded.talkgroup == 4001U);
        for (uint32_t len = 0U; len < 11U; len++) {
            CHECK_FALSE(P25Roaming::decodeSuidAnnouncement(NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID, affilBytes.data(), len, decoded));
        }

        // a non-SUID announcement sub-function is not a SUID form
        CHECK(P25Roaming::announcementLength(NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG) == 0U);
        CHECK(P25Roaming::encodeSuidAnnouncement(NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, entry, buffer, sizeof(buffer)) == 0U);
    }

    SECTION("Single_Announcement_Ranges") {
        uint8_t buffer[MSG_ANNC_GRP_AFFIL_SUID_LEN];
        SuidAnnouncement entry;
        entry.suid = SUID{ 0x100000U, 0x911U, 1U };
        CHECK(P25Roaming::encodeSuidAnnouncement(NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, entry, buffer, sizeof(buffer)) == 0U);
        entry.suid = suid;
        entry.talkgroup = 0x1000000U;
        CHECK(P25Roaming::encodeSuidAnnouncement(NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID, entry, buffer, sizeof(buffer)) == 0U);

        const std::vector<uint8_t> badWacn = { 0x0FU, 0x42U, 0x40U, 0x10U, 0x00U, 0x00U, 0x09U, 0x11U };
        SuidAnnouncement decoded;
        CHECK_FALSE(P25Roaming::decodeSuidAnnouncement(NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, badWacn.data(), 8U, decoded));
        const std::vector<uint8_t> badSys = { 0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x10U, 0x00U };
        CHECK_FALSE(P25Roaming::decodeSuidAnnouncement(NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, badSys.data(), 8U, decoded));
    }

    SECTION("Bulk_Announcements_Known_Bytes_And_Count_Checks") {
        std::vector<SuidAnnouncement> regs(2U);
        regs[0U].suid = suid;
        regs[1U].suid = SUID{ 0xDEE00U, 0x911U, 0x000001U };
        const std::vector<uint8_t> regBytes = P25Roaming::encodeSuidBulk(NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, regs);
        CHECK(regBytes == bytes({ { 0x00U, 0x00U, 0x00U, 0x02U }, unitBytes,
            { 0x00U, 0x00U, 0x01U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U } }));

        std::vector<SuidAnnouncement> affs(1U);
        affs[0U].suid = suid;
        affs[0U].talkgroup = 4001U;
        const std::vector<uint8_t> affBytes = P25Roaming::encodeSuidBulk(NET_SUBFUNC::ANNC_SUBFUNC_AFFILS_SUID, affs);
        CHECK(affBytes == bytes({ { 0x00U, 0x00U, 0x00U, 0x01U }, affilBytes }));

        CHECK(P25Roaming::encodeSuidBulk(NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, std::vector<SuidAnnouncement>()) ==
            std::vector<uint8_t>({ 0x00U, 0x00U, 0x00U, 0x00U }));

        std::vector<SuidAnnouncement> decoded;
        REQUIRE(P25Roaming::decodeSuidBulk(NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, regBytes.data(), (uint32_t)regBytes.size(), decoded));
        REQUIRE(decoded.size() == 2U);
        CHECK(decoded[1U].suid.unitId == 1U);
        REQUIRE(P25Roaming::decodeSuidBulk(NET_SUBFUNC::ANNC_SUBFUNC_AFFILS_SUID, affBytes.data(), (uint32_t)affBytes.size(), decoded));
        REQUIRE(decoded.size() == 1U);
        CHECK(decoded[0U].talkgroup == 4001U);

        // count overflow, count/length mismatch, truncated count and a bad entry are rejected without output
        decoded.assign(3U, SuidAnnouncement());
        const std::vector<uint8_t> overflow = bytes({ { 0xFFU, 0xFFU, 0xFFU, 0xFFU }, unitBytes });
        CHECK_FALSE(P25Roaming::decodeSuidBulk(NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, overflow.data(), (uint32_t)overflow.size(), decoded));
        const std::vector<uint8_t> shortBy = bytes({ { 0x00U, 0x00U, 0x00U, 0x02U }, unitBytes });
        CHECK_FALSE(P25Roaming::decodeSuidBulk(NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, shortBy.data(), (uint32_t)shortBy.size(), decoded));
        const std::vector<uint8_t> trailing = bytes({ { 0x00U, 0x00U, 0x00U, 0x01U }, unitBytes, { 0x00U } });
        CHECK_FALSE(P25Roaming::decodeSuidBulk(NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, trailing.data(), (uint32_t)trailing.size(), decoded));
        CHECK_FALSE(P25Roaming::decodeSuidBulk(NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, overflow.data(), 3U, decoded));
        const std::vector<uint8_t> badEntry = bytes({ { 0x00U, 0x00U, 0x00U, 0x01U }, { 0x0FU, 0x42U, 0x40U, 0x10U, 0x00U, 0x00U, 0x09U, 0x11U } });
        CHECK_FALSE(P25Roaming::decodeSuidBulk(NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, badEntry.data(), (uint32_t)badEntry.size(), decoded));
        CHECK(decoded.size() == 3U);
        CHECK_FALSE(P25Roaming::decodeSuidBulk(NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, regBytes.data(), (uint32_t)regBytes.size(), decoded));
    }

    SECTION("RPTC_JSON_Object") {
        json::value v;
        REQUIRE(json::parse(v, std::string("{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1 }}")).empty());
        RoamingPeerConfig peer;
        REQUIRE(P25Roaming::parseConfig(v.get<json::object>(), peer));
        CHECK(peer.netId == 0xDEE00U);
        CHECK(peer.sysId == 0x13BU);
        CHECK(peer.rfssId == 0x01U);

        json::object roam = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 0x01U);
        CHECK(roam["version"].get<uint32_t>() == 1U);
        CHECK(roam["netId"].get<uint32_t>() == 912896U);
        CHECK(roam["sysId"].get<uint32_t>() == 315U);
        CHECK(roam["rfssId"].get<uint32_t>() == 1U);

        json::object config = json::object();
        config["p25Roaming"].set<json::object>(roam);
        RoamingPeerConfig built;
        REQUIRE(P25Roaming::parseConfig(config, built));
        CHECK(built.netId == 0xDEE00U);

        const char* rejected[5U] = {
            "{\"identity\": \"no roaming\"}",
            "{\"p25Roaming\": { \"version\": 0, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1 }}",
            "{\"p25Roaming\": { \"version\": 1, \"netId\": 1048576, \"sysId\": 315, \"rfssId\": 1 }}",
            "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 0, \"rfssId\": 1 }}",
            "{\"p25Roaming\": { \"version\": 1, \"netId\": \"DEE00\", \"sysId\": 315 }}"
        };
        for (const char* text : rejected) {
            INFO(text);
            json::value r;
            REQUIRE(json::parse(r, std::string(text)).empty());
            RoamingPeerConfig out;
            CHECK_FALSE(P25Roaming::parseConfig(r.get<json::object>(), out));
        }
    }

    SECTION("RPTC_JSON_Untrusted_Numbers") {
        const char* bad[9U] = {
            "{\"p25Roaming\": { \"version\": 1, \"netId\": -1, \"sysId\": 315, \"rfssId\": 1 }}",
            "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896.5, \"sysId\": 315, \"rfssId\": 1 }}",
            "{\"p25Roaming\": { \"version\": 1, \"netId\": 4295880192, \"sysId\": 315, \"rfssId\": 1 }}",
            "{\"p25Roaming\": { \"version\": 1, \"netId\": 1e20, \"sysId\": 315, \"rfssId\": 1 }}",
            "{\"p25Roaming\": { \"version\": 1.5, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1 }}",
            "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 4294967297, \"rfssId\": 1 }}",
            "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1.9 }}",
            "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": \"1\" }}",
            "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 256 }}"
        };
        for (const char* text : bad) {
            INFO(text);
            json::value r;
            REQUIRE(json::parse(r, std::string(text)).empty());
            RoamingPeerConfig out;
            out.netId = 7U;
            out.sysId = 8U;
            out.rfssId = 9U;
            CHECK_FALSE(P25Roaming::parseConfig(r.get<json::object>(), out));
            CHECK(out.netId == 7U);
            CHECK(out.sysId == 8U);
            CHECK(out.rfssId == 9U);
        }

        // an absent rfssId is a downstream FNE (0)
        json::value ok;
        REQUIRE(json::parse(ok, std::string("{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315 }}")).empty());
        RoamingPeerConfig peer;
        peer.rfssId = 9U;
        REQUIRE(P25Roaming::parseConfig(ok.get<json::object>(), peer));
        CHECK(peer.rfssId == 0U);
        // an absent roaming member offers roaming
        CHECK(peer.roaming);
    }

    SECTION("RPTC_JSON_Object_Identity_Only") {
        // a roaming offer is unchanged on the wire; an identity-only offer adds "roaming": false
        json::object offer = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 0x01U, true);
        CHECK(offer.find("roaming") == offer.end());

        json::object identityOnly = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 0x01U, false);
        REQUIRE(identityOnly["roaming"].is<bool>());
        CHECK_FALSE(identityOnly["roaming"].get<bool>());

        json::object config = json::object();
        config["p25Roaming"].set<json::object>(identityOnly);
        RoamingPeerConfig built;
        REQUIRE(P25Roaming::parseConfig(config, built));
        CHECK(built.netId == 0xDEE00U);
        CHECK(built.sysId == 0x13BU);
        CHECK(built.rfssId == 0x01U);
        CHECK_FALSE(built.roaming);

        json::value v;
        REQUIRE(json::parse(v, std::string("{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"roaming\": false }}")).empty());
        RoamingPeerConfig peer;
        REQUIRE(P25Roaming::parseConfig(v.get<json::object>(), peer));
        CHECK_FALSE(peer.roaming);

        REQUIRE(json::parse(v, std::string("{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"roaming\": true }}")).empty());
        REQUIRE(P25Roaming::parseConfig(v.get<json::object>(), peer));
        CHECK(peer.roaming);

        // a present roaming member that is not a boolean is rejected and leaves the output untouched
        RoamingPeerConfig untouched;
        untouched.netId = 7U;
        REQUIRE(json::parse(v, std::string("{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"roaming\": 0 }}")).empty());
        CHECK_FALSE(P25Roaming::parseConfig(v.get<json::object>(), untouched));
        REQUIRE(json::parse(v, std::string("{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"roaming\": \"no\" }}")).empty());
        CHECK_FALSE(P25Roaming::parseConfig(v.get<json::object>(), untouched));
        CHECK(untouched.netId == 7U);
    }

    SECTION("RPTC_ACK_Payload") {
        uint8_t payload[CONFIG_ACK_ROAMING_LEN];
        // flags, WACN ID, System ID, then the negotiated version at byte 6
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU) == 7U);
        CHECK(std::vector<uint8_t>(payload, payload + 7U) == std::vector<uint8_t>({ 0xC0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U }));
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, true, 1U) == 7U);
        CHECK(std::vector<uint8_t>(payload, payload + 7U) == std::vector<uint8_t>({ 0xE0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U }));
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), false, 0xDEE00U, 0x13BU) == 1U);
        CHECK(payload[0U] == 0x80U);
        CHECK(P25Roaming::encodeConfigAck(payload, 6U, true, 0xDEE00U, 0x13BU) == 0U);
        // a version this build does not implement is never stated
        CHECK(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, true, 0U) == 0U);
        CHECK(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, true, 2U) == 0U);

        bool capable = true;
        uint32_t netId = 1U;
        uint32_t sysId = 1U;
        const uint8_t legacy[5U] = { 0x80U, 0x00U, 0x00U, 0x00U, 0x00U };
        REQUIRE(P25Roaming::decodeConfigAck(legacy, sizeof(legacy), capable, netId, sysId));
        CHECK_FALSE(capable);

        const uint8_t extended[10U] = { 0xC0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x00U, 0x00U, 0x00U };
        REQUIRE(P25Roaming::decodeConfigAck(extended, sizeof(extended), capable, netId, sysId));
        CHECK(capable);
        CHECK(netId == 0xDEE00U);
        CHECK(sysId == 0x13BU);

        CHECK_FALSE(P25Roaming::decodeConfigAck(extended, 3U, capable, netId, sysId));
        const uint8_t badWacn[6U] = { 0xC0U, 0x10U, 0x00U, 0x00U, 0x01U, 0x3BU };
        CHECK_FALSE(P25Roaming::decodeConfigAck(badWacn, sizeof(badWacn), capable, netId, sysId));
        CHECK_FALSE(P25Roaming::decodeConfigAck(extended, 0U, capable, netId, sysId));

        // a zero WACN ID or System ID is rejected, as parseConfig does, and the outputs are left untouched
        capable = false;
        netId = 0xAAAAAU;
        sysId = 0x555U;
        const uint8_t zeroWacn[6U] = { 0xC0U, 0x00U, 0x00U, 0x00U, 0x01U, 0x3BU };
        CHECK_FALSE(P25Roaming::decodeConfigAck(zeroWacn, sizeof(zeroWacn), capable, netId, sysId));
        const uint8_t zeroSysId[6U] = { 0xC0U, 0x0DU, 0xEEU, 0x00U, 0x00U, 0x00U };
        CHECK_FALSE(P25Roaming::decodeConfigAck(zeroSysId, sizeof(zeroSysId), capable, netId, sysId));
        CHECK_FALSE(capable);
        CHECK(netId == 0xAAAAAU);
        CHECK(sysId == 0x555U);

        CHECK(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0U, 0x13BU) == 0U);
        CHECK(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0U) == 0U);
    }

    SECTION("RPTC_ACK_Version") {
        bool capable = false;
        uint32_t netId = 0U;
        uint32_t sysId = 0U;
        bool unitCall = false;
        uint8_t version = 0xFFU;

        // a 6 byte payload from a master built before the version octet negotiates version 1
        const uint8_t v1[6U] = { 0xE0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU };
        REQUIRE(P25Roaming::decodeConfigAck(v1, sizeof(v1), capable, netId, sysId, &unitCall, &version));
        CHECK(capable);
        CHECK(unitCall);
        CHECK(version == 1U);

        // the same master's ACK frame as received: the payload followed by the frame's 4 zero bytes
        const uint8_t v1Padded[10U] = { 0xC0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x00U, 0x00U, 0x00U };
        version = 0xFFU;
        REQUIRE(P25Roaming::decodeConfigAck(v1Padded, sizeof(v1Padded), capable, netId, sysId, &unitCall, &version));
        CHECK(version == 1U);

        const uint8_t v1Explicit[11U] = { 0xC0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U };
        version = 0xFFU;
        REQUIRE(P25Roaming::decodeConfigAck(v1Explicit, sizeof(v1Explicit), capable, netId, sysId, &unitCall, &version));
        CHECK(version == 1U);

        // a master stating a later version is held to the highest version this build implements
        const uint8_t v2[7U] = { 0xC0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x02U };
        version = 0xFFU;
        REQUIRE(P25Roaming::decodeConfigAck(v2, sizeof(v2), capable, netId, sysId, &unitCall, &version));
        CHECK(version == ROAM_VERSION);

        // a peer offering a later version (and unit call version) negotiates the one this build implements
        json::value v;
        RoamingPeerConfig peer;
        REQUIRE(json::parse(v, std::string("{\"p25Roaming\": { \"version\": 2, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"unitCall\": 2 }}")).empty());
        REQUIRE(P25Roaming::parseConfig(v.get<json::object>(), peer));
        CHECK(peer.roaming);
        CHECK(peer.unitCall);
        CHECK(peer.version == 1U);

        RoamingPeerConfig zero;
        REQUIRE(json::parse(v, std::string("{\"p25Roaming\": { \"version\": 0, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1 }}")).empty());
        CHECK_FALSE(P25Roaming::parseConfig(v.get<json::object>(), zero));
    }

    SECTION("Unknown_Version_Request_Answered") {
        // a SERVING_REG stating version 2: the request is answered GEN_RSP 0x1C naming it, with its transaction ID
        uint8_t request[MSG_ROAM_SERVING_REG_LEN];
        ::memset(request, 0x00U, sizeof(request));
        request[0U] = 0x02U;
        request[1U] = 0x08U;
        SET_UINT32(0x01020304U, request, 2U);

        uint8_t rsp[MSG_ROAM_MAX_LEN];
        REQUIRE(P25Roaming::encodeVersionReject(NET_SUBFUNC::ROAM_SERVING_REG, request, sizeof(request), rsp, sizeof(rsp)) == 8U);
        CHECK(std::vector<uint8_t>(rsp, rsp + 8U) == std::vector<uint8_t>({ 0x01U, 0x08U, 0x01U, 0x02U, 0x03U, 0x04U, 0x00U, 0x1CU }));

        // a response, a short header and a known version are not answered
        CHECK(P25Roaming::encodeVersionReject(NET_SUBFUNC::ROAM_SERVING_REG_RSP, request, sizeof(request), rsp, sizeof(rsp)) == 0U);
        CHECK(P25Roaming::encodeVersionReject(NET_SUBFUNC::ROAM_SERVING_REG, request, ROAM_HEADER_LEN - 1U, rsp, sizeof(rsp)) == 0U);
        request[0U] = ROAM_VERSION;
        CHECK(P25Roaming::encodeVersionReject(NET_SUBFUNC::ROAM_SERVING_REG, request, sizeof(request), rsp, sizeof(rsp)) == 0U);

        // the decoders stay strict: a version they do not implement is dropped, and encoders refuse one
        request[0U] = 0x02U;
        RoamingMessage msg;
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG, request, sizeof(request), msg) == RoamDecode::BAD_VERSION);
        RoamingMessage out;
        out.subFunc = NET_SUBFUNC::ROAM_GEN_RSP;
        out.txnId = 1U;
        out.rejectedSubFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        out.result = RoamResult::GEN_PROC_UNSUPPORTED;
        out.version = 2U;
        CHECK(P25Roaming::encode(out, rsp, sizeof(rsp)) == 0U);
        out.version = 0U;
        CHECK(P25Roaming::encode(out, rsp, sizeof(rsp)) == 0U);
    }

    SECTION("Grant_Request_Source_System") {
        uint8_t grant[ROAM_GRANT_REQ_LEN];
        ::memset(grant, 0x00U, sizeof(grant));
        REQUIRE(P25Roaming::encodeGrantSource(grant, sizeof(grant), 0xDEE00U, 0x911U));
        const uint8_t expected[5U] = { 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
        for (uint32_t i = 0U; i < ROAM_GRANT_REQ_LEN; i++) {
            INFO("byte " << i);
            CHECK(grant[i] == ((i >= 4U && i <= 8U) ? expected[i - 4U] : 0x00U));
        }

        uint32_t netId = 0U;
        uint32_t sysId = 0U;
        REQUIRE(P25Roaming::decodeGrantSource(grant, sizeof(grant), netId, sysId));
        CHECK(netId == 0xDEE00U);
        CHECK(sysId == 0x911U);

        uint8_t zero[ROAM_GRANT_REQ_LEN];
        ::memset(zero, 0x00U, sizeof(zero));
        REQUIRE(P25Roaming::decodeGrantSource(zero, sizeof(zero), netId, sysId));
        CHECK(netId == 0U);
        CHECK(sysId == 0U);
        CHECK_FALSE(P25Roaming::decodeGrantSource(zero, ROAM_GRANT_REQ_LEN - 1U, netId, sysId));

        zero[7U] = 0x10U;
        CHECK_FALSE(P25Roaming::decodeGrantSource(zero, sizeof(zero), netId, sysId));

        uint8_t untouched[ROAM_GRANT_REQ_LEN];
        ::memset(untouched, 0x00U, sizeof(untouched));
        CHECK_FALSE(P25Roaming::encodeGrantSource(untouched, sizeof(untouched), 0x100000U, 0x911U));
        CHECK(untouched[4U] == 0x00U);
    }

    SECTION("Grant_Request_Source_Buffer_Length") {
        // exactly ROAM_GRANT_REQ_LEN bytes is enough; one byte short writes nothing
        uint8_t grant[ROAM_GRANT_REQ_LEN];
        ::memset(grant, 0x00U, sizeof(grant));
        CHECK_FALSE(P25Roaming::encodeGrantSource(grant, ROAM_GRANT_REQ_LEN - 1U, 0xDEE00U, 0x911U));
        for (uint32_t i = 0U; i < ROAM_GRANT_REQ_LEN; i++) {
            INFO("byte " << i);
            CHECK(grant[i] == 0x00U);
        }

        CHECK_FALSE(P25Roaming::encodeGrantSource(nullptr, ROAM_GRANT_REQ_LEN, 0xDEE00U, 0x911U));
        REQUIRE(P25Roaming::encodeGrantSource(grant, ROAM_GRANT_REQ_LEN, 0xDEE00U, 0x911U));
        const uint8_t expected[5U] = { 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
        CHECK(::memcmp(grant + 4U, expected, sizeof(expected)) == 0);
    }
}

namespace {
    /**
     * @brief Builds a group ROAMING message with the shared test header, SGID $DEE00.$911.$0FA1 and serving RFSS
     *  $DEE00.$13B RFSS $00.
     * @param subFunc ROAMING sub-function.
     * @returns RoamingMessage Message with test values.
     */
    RoamingMessage baseGroupMessage(uint8_t subFunc)
    {
        RoamingMessage msg;
        msg.subFunc = subFunc;
        msg.version = ROAM_VERSION;
        msg.hopCount = 8U;
        msg.txnId = 0x12345678U;
        msg.sgid = SGID{ 0xDEE00U, 0x911U, 0x0FA1U };
        msg.serving = RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U };
        return msg;
    }

    /**
     * @brief Encodes a ROAMING message into a buffer large enough for any sub-function.
     * @param msg Message to encode.
     * @returns std::vector<uint8_t> Encoded bytes (empty when the codec refused the message).
     */
    std::vector<uint8_t> encodeAny(const RoamingMessage& msg)
    {
        uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
        ::memset(buffer, 0xA5U, sizeof(buffer));
        const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
        return std::vector<uint8_t>(buffer, buffer + length);
    }

    const std::vector<uint8_t> SGID_BYTES = { 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U };
    const std::vector<uint8_t> GRP_RFSS_BYTES = { 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U };
    const std::vector<uint8_t> NO_ATTRIBUTES(19U, 0x00U);
} // namespace

TEST_CASE("P25 roaming group mobility codec", "[p25][network][roaming][codec][group]")
{
    SECTION("Group_Subfunctions_Are_Classified") {
        CHECK(P25Roaming::isGroup(NET_SUBFUNC::ROAM_GRP_SERVING_REG));
        CHECK(P25Roaming::isGroup(NET_SUBFUNC::ROAM_GRP_QUERY_RSP));
        CHECK_FALSE(P25Roaming::isGroup(NET_SUBFUNC::ROAM_QUERY_RSP));
        CHECK_FALSE(P25Roaming::isGroup(0x10U));
        CHECK_FALSE(P25Roaming::isGroup(NET_SUBFUNC::ROAM_GEN_RSP));
    }

    SECTION("SGID_Packs_As_WACN_SysID_GroupID") {
        const SGID sgid = { 0xDEE00U, 0x911U, 0x0FA1U };
        CHECK(sgid.pack() == 0xDEE009110FA1ULL);
        CHECK(SGID::unpack(0xDEE009110FA1ULL) == sgid);
        CHECK(SGID{ 0xFFFFFU, 0xFFFU, 0xFFFFU }.pack() == 0xFFFFFFFFFFFFULL);
        CHECK(SGID{ 0xFFFFFU, 0xFFFU, 0xFFFFU }.valid());
        CHECK_FALSE(SGID{ 0xDEE00U, 0x911U, 0x10000U }.valid());
        CHECK_FALSE(SGID{ 0x100000U, 0x911U, 1U }.valid());
        CHECK_FALSE(SGID{ 0xDEE00U, 0x1000U, 1U }.valid());
    }

    SECTION("Known_Answer_Vectors") {
        RoamingMessage msg = baseGroupMessage(NET_SUBFUNC::ROAM_GRP_SERVING_REG);
        CHECK(encodeAny(msg) == bytes({ HDR, SGID_BYTES, GRP_RFSS_BYTES }));

        msg = baseGroupMessage(NET_SUBFUNC::ROAM_GRP_SERVING_DEREG);
        CHECK(encodeAny(msg) == bytes({ HDR, SGID_BYTES, GRP_RFSS_BYTES }));

        // the minimum group service profile has no attributes (BACA 3.8.1.13.2)
        msg = baseGroupMessage(NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP);
        msg.result = RoamResult::SUCCESS;
        msg.expires = 18000U;
        CHECK(encodeAny(msg) == bytes({ HDR, SGID_BYTES, { 0x00U }, { 0x00U, 0x00U, 0x46U, 0x50U }, { 0x00U, 0x00U }, NO_ATTRIBUTES }));

        // the fully specified example of BACA 3.8.1.13.1 (g-agroup 0B4561A27271 is WACN $0B456, System $1A2, Group $7271)
        msg.expires = 3600U;
        msg.profile.present = ROAM_GSP_ALL;
        msg.profile.access = 1U;
        msg.profile.announcementGroup = SGID{ 0x0B456U, 0x1A2U, 0x7271U };
        msg.profile.priority = 2U;
        msg.profile.emergencyCapable = 1U;
        msg.profile.emergencyPreemption = 0U;
        msg.profile.rfHangTime = 0U;
        msg.profile.ccSetupTime = 0U;
        msg.profile.interruptMode = 0U;
        msg.profile.security = 1U;
        msg.profile.interconnect = 0U;
        msg.profile.interconnectSecure = 0U;
        CHECK(encodeAny(msg) == bytes({ HDR, SGID_BYTES, { 0x00U }, { 0x00U, 0x00U, 0x0EU, 0x10U }, { 0x07U, 0xFFU },
            { 0x01U, 0x00U, 0xB4U, 0x56U, 0x01U, 0xA2U, 0x72U, 0x71U, 0x02U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
              0x01U, 0x00U, 0x00U } }));

        // non-default values in every multi-byte and enumerated attribute
        msg.profile.access = 0U;
        msg.profile.priority = 10U;
        msg.profile.emergencyCapable = 0U;
        msg.profile.emergencyPreemption = 1U;
        msg.profile.rfHangTime = 32767U;
        msg.profile.ccSetupTime = 50U;
        msg.profile.interruptMode = 2U;
        msg.profile.security = 2U;
        msg.profile.interconnect = 1U;
        msg.profile.interconnectSecure = 1U;
        CHECK(encodeAny(msg) == bytes({ HDR, SGID_BYTES, { 0x00U }, { 0x00U, 0x00U, 0x0EU, 0x10U }, { 0x07U, 0xFFU },
            { 0x00U, 0x00U, 0xB4U, 0x56U, 0x01U, 0xA2U, 0x72U, 0x71U, 0x0AU, 0x00U, 0x01U, 0x7FU, 0xFFU, 0x00U, 0x32U, 0x02U,
              0x02U, 0x01U, 0x01U } }));

        // only g-sec present: every other attribute is written as zero whatever the structure holds
        msg.profile.present = ROAM_GSP_SEC;
        CHECK(encodeAny(msg) == bytes({ HDR, SGID_BYTES, { 0x00U }, { 0x00U, 0x00U, 0x0EU, 0x10U }, { 0x01U, 0x00U },
            { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
              0x02U, 0x00U, 0x00U } }));

        msg = baseGroupMessage(NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP);
        msg.result = RoamResult::MME_SG_REG_DISALLOWED;
        CHECK(encodeAny(msg) == bytes({ HDR, SGID_BYTES, { 0x1AU }, { 0x00U, 0x00U, 0x00U, 0x00U }, { 0x00U, 0x00U }, NO_ATTRIBUTES }));

        msg = baseGroupMessage(NET_SUBFUNC::ROAM_GRP_SERVING_DEREG_RSP);
        msg.result = RoamResult::MME_OBJ_NOT_REG_AT_SERV;
        CHECK(encodeAny(msg) == bytes({ HDR, SGID_BYTES, { 0x57U } }));

        msg = baseGroupMessage(NET_SUBFUNC::ROAM_GRP_HOME_DEREG);
        msg.qualifier = RoamQualifier::NON_ROAMED;
        CHECK(encodeAny(msg) == bytes({ HDR, SGID_BYTES, GRP_RFSS_BYTES, { 0x01U } }));

        msg = baseGroupMessage(NET_SUBFUNC::ROAM_GRP_HOME_DEREG_RSP);
        msg.result = RoamResult::MME_SG_UNKNOWN;
        CHECK(encodeAny(msg) == bytes({ HDR, SGID_BYTES, { 0x21U } }));

        msg = baseGroupMessage(NET_SUBFUNC::ROAM_GRP_QUERY);
        msg.queryType = RoamQueryType::CONFIRMED;
        CHECK(encodeAny(msg) == bytes({ HDR, SGID_BYTES, GRP_RFSS_BYTES, { 0x02U } }));

        msg = baseGroupMessage(NET_SUBFUNC::ROAM_GRP_QUERY_RSP);
        msg.result = RoamResult::SUCCESS;
        CHECK(encodeAny(msg) == bytes({ HDR, SGID_BYTES, { 0x00U } }));
    }

    SECTION("Decode_Reads_The_Known_Answer_Vectors") {
        const std::vector<uint8_t> reg = bytes({ HDR, SGID_BYTES, GRP_RFSS_BYTES });
        RoamingMessage msg;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_GRP_SERVING_REG, reg.data(), (uint32_t)reg.size(), msg) == RoamDecode::OK);
        CHECK(msg.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG);
        CHECK(msg.hopCount == 8U);
        CHECK(msg.txnId == 0x12345678U);
        CHECK(msg.sgid == SGID{ 0xDEE00U, 0x911U, 0x0FA1U });
        CHECK(msg.serving == RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U });

        // absent attributes read as their BACA defaults (BACA 3.8.1, Table 27)
        const std::vector<uint8_t> minimal = bytes({ HDR, SGID_BYTES, { 0x00U }, { 0x00U, 0x00U, 0x46U, 0x50U }, { 0x00U, 0x00U }, NO_ATTRIBUTES });
        RoamingMessage rsp;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP, minimal.data(), (uint32_t)minimal.size(), rsp) == RoamDecode::OK);
        CHECK(rsp.result == RoamResult::SUCCESS);
        CHECK(rsp.expires == 18000U);
        CHECK(rsp.profile.present == 0U);
        CHECK(rsp.profile.access == 1U);
        CHECK_FALSE(rsp.profile.has(ROAM_GSP_AGROUP));
        CHECK(rsp.profile.priority == 0U);
        CHECK(rsp.profile.emergencyCapable == 1U);
        CHECK(rsp.profile.emergencyPreemption == 0U);
        CHECK(rsp.profile.rfHangTime == 0U);
        CHECK(rsp.profile.ccSetupTime == 0U);
        CHECK(rsp.profile.interruptMode == 0U);
        CHECK(rsp.profile.security == ROAM_GSP_SEC_BOTH);
        CHECK(rsp.profile.interconnect == 0U);
        CHECK(rsp.profile.interconnectSecure == 0U);

        const std::vector<uint8_t> full = bytes({ HDR, SGID_BYTES, { 0x00U }, { 0x00U, 0x00U, 0x0EU, 0x10U }, { 0x07U, 0xFFU },
            { 0x00U, 0x00U, 0xB4U, 0x56U, 0x01U, 0xA2U, 0x72U, 0x71U, 0x0AU, 0x00U, 0x01U, 0x7FU, 0xFFU, 0x00U, 0x32U, 0x02U,
              0x02U, 0x01U, 0x01U } });
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP, full.data(), (uint32_t)full.size(), rsp) == RoamDecode::OK);
        CHECK(rsp.expires == 3600U);
        CHECK(rsp.profile.present == ROAM_GSP_ALL);
        CHECK(rsp.profile.access == 0U);
        CHECK(rsp.profile.announcementGroup == SGID{ 0x0B456U, 0x1A2U, 0x7271U });
        CHECK(rsp.profile.priority == 10U);
        CHECK(rsp.profile.emergencyCapable == 0U);
        CHECK(rsp.profile.emergencyPreemption == 1U);
        CHECK(rsp.profile.rfHangTime == 32767U);
        CHECK(rsp.profile.ccSetupTime == 50U);
        CHECK(rsp.profile.interruptMode == 2U);
        CHECK(rsp.profile.security == ROAM_GSP_SEC_SECURE);
        CHECK(rsp.profile.interconnect == 1U);
        CHECK(rsp.profile.interconnectSecure == 1U);

        const std::vector<uint8_t> hdereg = bytes({ { 0x01U, 0x07U, 0x00U, 0x00U, 0x00U, 0x2AU }, SGID_BYTES, GRP_RFSS_BYTES, { 0x01U } });
        RoamingMessage d1;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_GRP_HOME_DEREG, hdereg.data(), (uint32_t)hdereg.size(), d1) == RoamDecode::OK);
        CHECK(d1.hopCount == 7U);
        CHECK(d1.txnId == 0x0000002AU);
        CHECK(d1.sgid == SGID{ 0xDEE00U, 0x911U, 0x0FA1U });
        CHECK(d1.serving == RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U });
        CHECK(d1.qualifier == RoamQualifier::NON_ROAMED);

        const std::vector<uint8_t> query = bytes({ HDR, SGID_BYTES, GRP_RFSS_BYTES, { 0x01U } });
        RoamingMessage d2;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_GRP_QUERY, query.data(), (uint32_t)query.size(), d2) == RoamDecode::OK);
        CHECK(d2.queryType == RoamQueryType::FORCED);
        CHECK(d2.serving == RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U });

        // an undefined query type is decoded; the serving side answers it GEN_PROC_UNSUPPORTED
        const std::vector<uint8_t> serving = bytes({ HDR, SGID_BYTES, GRP_RFSS_BYTES, { 0x03U } });
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_GRP_QUERY, serving.data(), (uint32_t)serving.size(), d2) == RoamDecode::OK);
        CHECK(d2.queryType == RoamQueryType::SERVING);

        for (uint8_t subFunc : { NET_SUBFUNC::ROAM_GRP_SERVING_DEREG_RSP, NET_SUBFUNC::ROAM_GRP_HOME_DEREG_RSP, NET_SUBFUNC::ROAM_GRP_QUERY_RSP }) {
            INFO("subFunc " << (uint32_t)subFunc);
            const std::vector<uint8_t> r = bytes({ HDR, SGID_BYTES, { 0x21U } });
            RoamingMessage d3;
            REQUIRE(P25Roaming::decode(subFunc, r.data(), (uint32_t)r.size(), d3) == RoamDecode::OK);
            CHECK(d3.sgid == SGID{ 0xDEE00U, 0x911U, 0x0FA1U });
            CHECK(d3.result == RoamResult::MME_SG_UNKNOWN);
        }
    }

    SECTION("Profile_Ranges_And_Absent_Attributes") {
        // byte offsets inside the 39-byte response: presence 18 - 19, g-access 20, g-agroup 21 - 27, g-pri 28, g-ecap 29,
        //  g-eprempt 30, g-rfhangt 31 - 32, g-ccsetupT 33 - 34, g-intmode 35, g-sec 36, g-ic 37, g-icsecstart 38
        const std::vector<uint8_t> base = bytes({ HDR, SGID_BYTES, { 0x00U }, { 0x00U, 0x00U, 0x46U, 0x50U }, { 0x00U, 0x00U }, NO_ATTRIBUTES });

        struct Case {
            uint16_t present;
            uint32_t offset;
            std::vector<uint8_t> value;
            bool ok;
        };
        const std::vector<Case> cases = {
            { 0x0800U, 20U, { 0x00U }, false },                                         // undefined presence bit
            { 0x0000U, 36U, { 0x01U }, false },                                         // absent g-sec must be zero
            { 0x0000U, 21U, { 0x00U, 0xB4U, 0x56U, 0x01U, 0xA2U, 0x72U, 0x71U }, false }, // absent g-agroup must be zero
            { 0x0000U, 31U, { 0x00U, 0x01U }, false },                                  // absent g-rfhangt must be zero
            { ROAM_GSP_ACCESS, 20U, { 0x01U }, true },
            { ROAM_GSP_ACCESS, 20U, { 0x02U }, false },
            { ROAM_GSP_PRIORITY, 28U, { 0x00U }, false },
            { ROAM_GSP_PRIORITY, 28U, { 0x01U }, true },
            { ROAM_GSP_PRIORITY, 28U, { 0x0AU }, true },
            { ROAM_GSP_PRIORITY, 28U, { 0x0BU }, false },
            { ROAM_GSP_ECAP, 29U, { 0x02U }, false },
            { ROAM_GSP_EPREEMPT, 30U, { 0x02U }, false },
            { ROAM_GSP_RFHANGT, 31U, { 0x7FU, 0xFFU }, true },
            { ROAM_GSP_RFHANGT, 31U, { 0x80U, 0x00U }, false },
            { ROAM_GSP_CCSETUPT, 33U, { 0x7FU, 0xFFU }, true },
            { ROAM_GSP_CCSETUPT, 33U, { 0x80U, 0x00U }, false },
            { ROAM_GSP_INTMODE, 35U, { 0x02U }, true },
            { ROAM_GSP_INTMODE, 35U, { 0x03U }, false },
            { ROAM_GSP_SEC, 36U, { 0x00U }, false },
            { ROAM_GSP_SEC, 36U, { 0x03U }, true },
            { ROAM_GSP_SEC, 36U, { 0x04U }, false },
            { ROAM_GSP_IC, 37U, { 0x02U }, false },
            { ROAM_GSP_ICSECSTART, 38U, { 0x02U }, false },
            { ROAM_GSP_AGROUP, 21U, { 0x00U, 0xB4U, 0x56U, 0x01U, 0xA2U, 0x72U, 0x71U }, true },
            { ROAM_GSP_AGROUP, 21U, { 0x00U, 0xB4U, 0x56U, 0x01U, 0xA2U, 0x00U, 0x00U }, false }, // Group ID 0
            { ROAM_GSP_AGROUP, 21U, { 0x00U, 0x00U, 0x00U, 0x01U, 0xA2U, 0x72U, 0x71U }, false }, // WACN ID 0
            { ROAM_GSP_AGROUP, 21U, { 0x10U, 0x00U, 0x00U, 0x01U, 0xA2U, 0x72U, 0x71U }, false }, // WACN ID $100000
            { ROAM_GSP_AGROUP, 21U, { 0x00U, 0xB4U, 0x56U, 0x10U, 0x00U, 0x72U, 0x71U }, false }  // System ID $1000
        };

        for (const Case& c : cases) {
            std::vector<uint8_t> data = base;
            data[18U] = (uint8_t)(c.present >> 8);
            data[19U] = (uint8_t)(c.present & 0xFFU);
            for (size_t i = 0U; i < c.value.size(); i++) {
                data[c.offset + i] = c.value[i];
            }

            INFO("present " << (uint32_t)c.present << " offset " << c.offset);
            RoamingMessage untouched;
            untouched.txnId = 0xCAFEF00DU;
            const RoamDecode::E status = P25Roaming::decode(NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP, data.data(), (uint32_t)data.size(), untouched);
            CHECK(status == (c.ok ? RoamDecode::OK : RoamDecode::OUT_OF_RANGE));
            if (!c.ok) {
                CHECK(untouched.txnId == 0xCAFEF00DU);
            }
        }

        // the encoder refuses a profile it could not decode again
        RoamingMessage msg = baseGroupMessage(NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP);
        msg.profile.present = ROAM_GSP_PRIORITY;
        msg.profile.priority = 11U;
        CHECK(encodeAny(msg).empty());
        msg.profile.present = 0x0800U;
        CHECK(encodeAny(msg).empty());
        msg.profile.present = ROAM_GSP_AGROUP;
        msg.profile.announcementGroup = SGID{ 0xDEE00U, 0x911U, 0U };
        CHECK(encodeAny(msg).empty());
    }

    SECTION("Identity_Ranges_Qualifier_And_Serving_RFSS") {
        RoamingMessage msg = baseGroupMessage(NET_SUBFUNC::ROAM_GRP_SERVING_REG);
        msg.sgid = SGID{ 0xFFFFFU, 0xFFFU, 0xFFFFU };
        const std::vector<uint8_t> max = encodeAny(msg);
        CHECK(max == bytes({ HDR, { 0x0FU, 0xFFU, 0xFFU, 0x0FU, 0xFFU, 0xFFU, 0xFFU }, GRP_RFSS_BYTES }));
        RoamingMessage decoded;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_GRP_SERVING_REG, max.data(), (uint32_t)max.size(), decoded) == RoamDecode::OK);
        CHECK(decoded.sgid == SGID{ 0xFFFFFU, 0xFFFU, 0xFFFFU });

        msg.sgid = SGID{ 0x100000U, 0x911U, 1U };
        CHECK(encodeAny(msg).empty());
        msg.sgid = SGID{ 0xDEE00U, 0x1000U, 1U };
        CHECK(encodeAny(msg).empty());
        msg.sgid = SGID{ 0xDEE00U, 0x911U, 0x10000U };
        CHECK(encodeAny(msg).empty());

        // a group request names a valid serving RFSS
        msg = baseGroupMessage(NET_SUBFUNC::ROAM_GRP_SERVING_REG);
        msg.serving = RfssIdentity{ 0xDEE00U, 0x1000U, 0U };
        CHECK(encodeAny(msg).empty());

        RoamingMessage untouched;
        untouched.txnId = 0xCAFEF00DU;
        const std::vector<uint8_t> wacn = bytes({ HDR, { 0x10U, 0x00U, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U }, GRP_RFSS_BYTES });
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_GRP_SERVING_REG, wacn.data(), (uint32_t)wacn.size(), untouched) == RoamDecode::OUT_OF_RANGE);
        const std::vector<uint8_t> sys = bytes({ HDR, { 0x0DU, 0xEEU, 0x00U, 0x10U, 0x00U, 0x0FU, 0xA1U }, { 0x00U } });
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_GRP_QUERY_RSP, sys.data(), (uint32_t)sys.size(), untouched) == RoamDecode::OUT_OF_RANGE);
        const std::vector<uint8_t> rfss = bytes({ HDR, SGID_BYTES, { 0x0DU, 0xEEU, 0x00U, 0x10U, 0x00U, 0x00U }, { 0x01U } });
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_GRP_QUERY, rfss.data(), (uint32_t)rfss.size(), untouched) == RoamDecode::OUT_OF_RANGE);
        const std::vector<uint8_t> qualifier = bytes({ HDR, SGID_BYTES, GRP_RFSS_BYTES, { 0x02U } });
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_GRP_HOME_DEREG, qualifier.data(), (uint32_t)qualifier.size(), untouched) == RoamDecode::OUT_OF_RANGE);
        const std::vector<uint8_t> v2 = bytes({ { 0x02U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U }, SGID_BYTES, { 0x00U } });
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_GRP_QUERY_RSP, v2.data(), (uint32_t)v2.size(), untouched) == RoamDecode::BAD_VERSION);
        CHECK(untouched.txnId == 0xCAFEF00DU);
        CHECK(untouched.subFunc == 0U);
    }
}

TEST_CASE("P25 roaming host group report and status codec", "[p25][network][roaming][codec][group][host]")
{
    // hand-assembled: version 1, hop count 8, txnId $0000ABCD, SGID $DEE00.$911.$0FA1
    const std::vector<uint8_t> HDR_SGID = { 0x01U, 0x08U, 0x00U, 0x00U, 0xABU, 0xCDU, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U };
    const SGID sg = { 0xDEE00U, 0x911U, 0x0FA1U };
    const SUID unit = { 0xDEE00U, 0x13BU, 0x001234U };

    SECTION("Host_Group_Subfunctions_Are_Classified") {
        // host exchanges are never relayed between FNEs, so they are not FNE group mobility
        CHECK(P25Roaming::isHostGroup(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL));
        CHECK(P25Roaming::isHostGroup(NET_SUBFUNC::ROAM_HOST_GRP_STATUS));
        CHECK_FALSE(P25Roaming::isHostGroup(NET_SUBFUNC::ROAM_GRP_QUERY_RSP));
        CHECK_FALSE(P25Roaming::isHostGroup(0x14U));
        CHECK_FALSE(P25Roaming::isGroup(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL));
    }

    SECTION("Report_Known_Answer_Bytes") {
        // SUID $DEE00.$13B.$001234 at 13 - 20
        std::vector<uint8_t> expected = HDR_SGID;
        expected.insert(expected.end(), { 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x12U, 0x34U });
        REQUIRE(expected.size() == 21U);

        for (uint8_t subFunc : { (uint8_t)NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, (uint8_t)NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL }) {
            RoamingMessage msg;
            msg.subFunc = subFunc;
            msg.txnId = 0x0000ABCDU;
            msg.sgid = sg;
            msg.suid = unit;

            uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
            REQUIRE(P25Roaming::encode(msg, buffer, sizeof(buffer)) == 21U);
            CHECK(std::vector<uint8_t>(buffer, buffer + 21U) == expected);

            RoamingMessage out;
            REQUIRE(P25Roaming::decode(subFunc, expected.data(), (uint32_t)expected.size(), out) == RoamDecode::OK);
            CHECK(out.subFunc == subFunc);
            CHECK(out.txnId == 0x0000ABCDU);
            CHECK(out.hopCount == 8U);
            CHECK(out.sgid == sg);
            CHECK(out.suid == unit);
        }
    }

    SECTION("Status_Known_Answer_Bytes") {
        // REGISTERED; presence $012D = g-access, g-pri, g-ecap, g-rfhangt, g-sec; g-access 0, g-pri 7, g-ecap 1,
        //  g-rfhangt 3.0 s, g-sec 2 (secure only); absent attributes zero
        std::vector<uint8_t> expected = HDR_SGID;
        expected.insert(expected.end(), { 0x01U, 0x01U, 0x2DU, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x07U, 0x01U,
            0x00U, 0x00U, 0x1EU, 0x00U, 0x00U, 0x00U, 0x02U, 0x00U, 0x00U });
        REQUIRE(expected.size() == 35U);

        GroupServiceProfile profile;
        profile.present = ROAM_GSP_ACCESS | ROAM_GSP_PRIORITY | ROAM_GSP_ECAP | ROAM_GSP_RFHANGT | ROAM_GSP_SEC;
        profile.access = 0U;
        profile.priority = 7U;
        profile.emergencyCapable = 1U;
        profile.rfHangTime = 30U;
        profile.security = ROAM_GSP_SEC_SECURE;

        for (uint8_t subFunc : { (uint8_t)NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, (uint8_t)NET_SUBFUNC::ROAM_HOST_GRP_STATUS }) {
            RoamingMessage msg;
            msg.subFunc = subFunc;
            msg.txnId = 0x0000ABCDU;
            msg.sgid = sg;
            msg.groupStatus = RoamGroupStatus::REGISTERED;
            msg.profile = profile;

            uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
            REQUIRE(P25Roaming::encode(msg, buffer, sizeof(buffer)) == 35U);
            CHECK(std::vector<uint8_t>(buffer, buffer + 35U) == expected);

            RoamingMessage out;
            REQUIRE(P25Roaming::decode(subFunc, expected.data(), (uint32_t)expected.size(), out) == RoamDecode::OK);
            CHECK(out.sgid == sg);
            CHECK(out.groupStatus == RoamGroupStatus::REGISTERED);
            CHECK(out.profile.present == profile.present);
            CHECK(out.profile.access == 0U);
            CHECK(out.profile.priority == 7U);
            CHECK(out.profile.emergencyCapable == 1U);
            CHECK(out.profile.rfHangTime == 30U);
            CHECK(out.profile.security == ROAM_GSP_SEC_SECURE);
            CHECK(out.profile.interruptMode == 0U);
        }

        // a status without a registration carries an all-zero profile that reads as every default
        std::vector<uint8_t> refused = HDR_SGID;
        refused.push_back(RoamGroupStatus::DISALLOWED);
        refused.insert(refused.end(), 21U, 0x00U);
        RoamingMessage out;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_GRP_STATUS, refused.data(), (uint32_t)refused.size(), out) == RoamDecode::OK);
        CHECK(out.groupStatus == RoamGroupStatus::DISALLOWED);
        CHECK(out.profile.present == 0U);
        CHECK(out.profile.access == 1U);
        CHECK(out.profile.security == ROAM_GSP_SEC_BOTH);
    }

    SECTION("Out_Of_Range_Fields_Are_Refused") {
        RoamingMessage untouched;
        untouched.txnId = 0xCAFEF00DU;

        // undefined status 8
        std::vector<uint8_t> status = HDR_SGID;
        status.push_back(0x08U);
        status.insert(status.end(), 21U, 0x00U);
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_GRP_STATUS, status.data(), (uint32_t)status.size(), untouched) == RoamDecode::OUT_OF_RANGE);

        // undefined presence bit $0800
        std::vector<uint8_t> presence = HDR_SGID;
        presence.insert(presence.end(), { 0x01U, 0x08U, 0x00U });
        presence.insert(presence.end(), 19U, 0x00U);
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, presence.data(), (uint32_t)presence.size(), untouched) == RoamDecode::OUT_OF_RANGE);

        // an absent attribute must be zero on the wire (g-sec 2 with no presence bit)
        std::vector<uint8_t> absent = HDR_SGID;
        absent.insert(absent.end(), { 0x01U, 0x00U, 0x00U });
        absent.insert(absent.end(), 19U, 0x00U);
        absent[32U] = 0x02U;
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, absent.data(), (uint32_t)absent.size(), untouched) == RoamDecode::OUT_OF_RANGE);

        // SUID WACN ID $100000 and SGID System ID $1000
        std::vector<uint8_t> wacn = HDR_SGID;
        wacn.insert(wacn.end(), { 0x10U, 0x00U, 0x00U, 0x01U, 0x3BU, 0x00U, 0x12U, 0x34U });
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, wacn.data(), (uint32_t)wacn.size(), untouched) == RoamDecode::OUT_OF_RANGE);
        std::vector<uint8_t> sys = { 0x01U, 0x08U, 0x00U, 0x00U, 0xABU, 0xCDU, 0x0DU, 0xEEU, 0x00U, 0x10U, 0x00U, 0x0FU, 0xA1U,
            0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x12U, 0x34U };
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL, sys.data(), (uint32_t)sys.size(), untouched) == RoamDecode::OUT_OF_RANGE);
        CHECK(untouched.txnId == 0xCAFEF00DU);

        // the encoder refuses the same values
        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_HOST_GRP_STATUS;
        msg.sgid = sg;
        msg.groupStatus = 8U;
        uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
        CHECK(P25Roaming::encode(msg, buffer, sizeof(buffer)) == 0U);
        msg.groupStatus = RoamGroupStatus::REGISTERED;
        msg.profile.present = 0x0800U;
        CHECK(P25Roaming::encode(msg, buffer, sizeof(buffer)) == 0U);
        msg.subFunc = NET_SUBFUNC::ROAM_HOST_GRP_AFFIL;
        msg.suid.netId = 0x100000U;
        CHECK(P25Roaming::encode(msg, buffer, sizeof(buffer)) == 0U);
    }
}

TEST_CASE("P25 roaming presence, unit Home Deregistration qualifier, interested, access and flags are range checked", "[p25][network][roaming][range]")
{
    // header (version 1, hop count 8, transaction ID $01020304), then SUID $DEE00.$911.$000001
    const std::vector<uint8_t> head = { 0x01U, 0x08U, 0x01U, 0x02U, 0x03U, 0x04U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x00U, 0x00U, 0x01U };
    const SUID suid = { 0xDEE00U, 0x911U, 0x000001U };

    auto bytesOf = [&](std::initializer_list<uint8_t> body) {
        std::vector<uint8_t> bytes = head;
        bytes.insert(bytes.end(), body);
        return bytes;
    };
    auto encoded = [](const RoamingMessage& msg) {
        uint8_t buffer[MSG_ROAM_MAX_LEN];
        const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
        return std::vector<uint8_t>(buffer, buffer + length);
    };

    SECTION("Serving_Registration_Presence") {
        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        msg.txnId = 0x01020304U;
        msg.suid = suid;
        msg.serving = RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U };

        // serving RFSS $DEE00.$13B RFSS $01, then presence at byte 20
        for (uint8_t presence : { (uint8_t)RoamPresence::NOT_CONFIRMED, (uint8_t)RoamPresence::CONFIRMED }) {
            const std::vector<uint8_t> bytes = bytesOf({ 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, presence });
            msg.presence = presence;
            CHECK(encoded(msg) == bytes);
            RoamingMessage out;
            REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG, bytes.data(), (uint32_t)bytes.size(), out) == RoamDecode::OK);
            CHECK(out.presence == presence);
        }

        const std::vector<uint8_t> past = bytesOf({ 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x02U });
        RoamingMessage untouched;
        untouched.txnId = 0x55U;
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG, past.data(), (uint32_t)past.size(), untouched) == RoamDecode::OUT_OF_RANGE);
        CHECK(untouched.txnId == 0x55U);
        msg.presence = 0x02U;
        CHECK(encoded(msg).empty());
    }

    SECTION("Unit_Home_Deregistration_Qualifier") {
        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_HOME_DEREG;
        msg.txnId = 0x01020304U;
        msg.suid = suid;

        for (uint8_t qualifier : { (uint8_t)RoamQualifier::ROAMED, (uint8_t)RoamQualifier::NON_ROAMED }) {
            const std::vector<uint8_t> bytes = bytesOf({ qualifier });
            msg.qualifier = qualifier;
            CHECK(encoded(msg) == bytes);
            RoamingMessage out;
            REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_HOME_DEREG, bytes.data(), (uint32_t)bytes.size(), out) == RoamDecode::OK);
            CHECK(out.qualifier == qualifier);
        }

        const std::vector<uint8_t> past = bytesOf({ 0x02U });
        RoamingMessage out;
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOME_DEREG, past.data(), (uint32_t)past.size(), out) == RoamDecode::OUT_OF_RANGE);
        msg.qualifier = 0x02U;
        CHECK(encoded(msg).empty());
    }

    SECTION("Query_Response_Interested") {
        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_QUERY_RSP;
        msg.txnId = 0x01020304U;
        msg.suid = suid;
        msg.result = RoamResult::SUCCESS;

        // result at byte 14, interested at byte 15
        for (uint8_t interested : { (uint8_t)0U, (uint8_t)ROAM_INTERESTED }) {
            const std::vector<uint8_t> bytes = bytesOf({ 0x00U, interested });
            msg.interested = interested;
            CHECK(encoded(msg) == bytes);
            RoamingMessage out;
            REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_QUERY_RSP, bytes.data(), (uint32_t)bytes.size(), out) == RoamDecode::OK);
            CHECK(out.interested == interested);
        }

        const std::vector<uint8_t> past = bytesOf({ 0x00U, 0x02U });
        RoamingMessage out;
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_QUERY_RSP, past.data(), (uint32_t)past.size(), out) == RoamDecode::OUT_OF_RANGE);
        msg.interested = 0x02U;
        CHECK(encoded(msg).empty());
    }

    SECTION("Serving_Registration_Response_Access_And_Flags") {
        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        msg.txnId = 0x01020304U;
        msg.suid = suid;
        msg.result = RoamResult::SUCCESS;
        msg.expires = 18000U;

        // result at byte 14, expires 18000 ($00004650) at bytes 15 - 18, access at byte 19, flags at byte 20; the
        //  highest defined access (2, emergency only) with the one defined flag (bit 7, radio inhibited)
        const std::vector<uint8_t> highest = bytesOf({ 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x02U, 0x80U });
        msg.access = RoamAccess::EMERGENCY_ONLY;
        msg.flags = ROAM_FLAG_RADIO_INHIBITED;
        CHECK(encoded(msg) == highest);
        RoamingMessage out;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, highest.data(), (uint32_t)highest.size(), out) == RoamDecode::OK);
        CHECK(out.access == RoamAccess::EMERGENCY_ONLY);
        CHECK(out.flags == ROAM_FLAG_RADIO_INHIBITED);

        // one past the highest access is refused on encode, as it is rejected on decode
        const std::vector<uint8_t> pastAccess = bytesOf({ 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x03U, 0x80U });
        CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, pastAccess.data(), (uint32_t)pastAccess.size(), out) == RoamDecode::OUT_OF_RANGE);
        msg.access = 0x03U;
        CHECK(encoded(msg).empty());
        msg.access = 0xFFU;
        CHECK(encoded(msg).empty());

        // any reserved flag bit (4 - 0) is refused on encode, alone or beside bits 7 - 5, as it is rejected on decode
        msg.access = RoamAccess::FULL;
        for (uint8_t flags : { (uint8_t)0x10U, (uint8_t)0x01U, (uint8_t)0xF0U, (uint8_t)0xFFU }) {
            INFO("flags " << (uint32_t)flags);
            const std::vector<uint8_t> bad = bytesOf({ 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x01U, flags });
            CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, bad.data(), (uint32_t)bad.size(), out) == RoamDecode::OUT_OF_RANGE);
            msg.flags = flags;
            CHECK(encoded(msg).empty());
        }

        // the 27-byte form carrying the unit service profile is refused the same way
        msg.flags = 0x00U;
        msg.hasUnitProfile = true;
        msg.unitProfile.unitCall = RoamUnitCall::BOTH;
        msg.unitProfile.availCheck = RoamAvailCheck::AVAILABILITY_ONLY;
        CHECK(encoded(msg).size() == MSG_ROAM_SERVING_REG_RSP_PROFILE_LEN);
        msg.access = 0x03U;
        CHECK(encoded(msg).empty());
        msg.access = RoamAccess::FULL;
        msg.flags = 0x10U;
        CHECK(encoded(msg).empty());
    }

    SECTION("Result_Codes_Are_Not_Range_Checked") {
        // an undefined result reads as a failure rather than dropping the response
        const std::vector<uint8_t> bytes = bytesOf({ 0x7EU, 0x00U });
        RoamingMessage out;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_QUERY_RSP, bytes.data(), (uint32_t)bytes.size(), out) == RoamDecode::OK);
        CHECK(out.result == 0x7EU);
    }
}

TEST_CASE("P25 roaming talker SUID field and its RPTC ACK bit", "[network][roaming][talker]")
{
    SECTION("Field_Known_Answer") {
        // SUID $BB800.$002.1001 ($0003E9) at offset 4 of a 16 byte buffer: WACN ID 3 octets, System ID 2 octets,
        //  Unit ID 3 octets
        const uint8_t expected[16U] = { 0xAAU, 0xAAU, 0xAAU, 0xAAU, 0x0BU, 0xB8U, 0x00U, 0x00U, 0x02U, 0x00U, 0x03U, 0xE9U,
            0xAAU, 0xAAU, 0xAAU, 0xAAU };
        uint8_t buffer[16U];
        ::memset(buffer, 0xAAU, sizeof(buffer));
        REQUIRE(P25Roaming::encodeTalkerSuid(buffer, sizeof(buffer), 4U, SUID{ 0xBB800U, 0x002U, 1001U }));
        CHECK(::memcmp(buffer, expected, sizeof(expected)) == 0);

        SUID talker;
        REQUIRE(P25Roaming::decodeTalkerSuid(expected, sizeof(expected), 4U, talker));
        CHECK(talker == SUID{ 0xBB800U, 0x002U, 1001U });
    }

    SECTION("All_Zero_Names_No_Talker") {
        const uint8_t zero[8U] = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U };
        SUID talker;
        CHECK_FALSE(P25Roaming::decodeTalkerSuid(zero, sizeof(zero), 0U, talker));

        // an invalid talker clears the field
        uint8_t buffer[8U];
        ::memset(buffer, 0xAAU, sizeof(buffer));
        CHECK_FALSE(P25Roaming::encodeTalkerSuid(buffer, sizeof(buffer), 0U, SUID()));
        CHECK(::memcmp(buffer, zero, sizeof(zero)) == 0);
    }

    SECTION("Bounds_And_Range") {
        uint8_t buffer[8U];
        ::memset(buffer, 0x00U, sizeof(buffer));
        CHECK_FALSE(P25Roaming::encodeTalkerSuid(buffer, 7U, 0U, SUID{ 0xBB800U, 0x002U, 1001U }));
        CHECK_FALSE(P25Roaming::encodeTalkerSuid(buffer, sizeof(buffer), 1U, SUID{ 0xBB800U, 0x002U, 1001U }));
        CHECK_FALSE(P25Roaming::encodeTalkerSuid(buffer, sizeof(buffer), 9U, SUID{ 0xBB800U, 0x002U, 1001U }));

        SUID talker;
        // Unit ID 0, WACN ID 0 and a WACN ID above 20 bits name no talker
        const uint8_t unitZero[8U] = { 0x0BU, 0xB8U, 0x00U, 0x00U, 0x02U, 0x00U, 0x00U, 0x00U };
        const uint8_t wacnZero[8U] = { 0x00U, 0x00U, 0x00U, 0x00U, 0x02U, 0x00U, 0x03U, 0xE9U };
        const uint8_t wacnWide[8U] = { 0x10U, 0x00U, 0x00U, 0x00U, 0x02U, 0x00U, 0x03U, 0xE9U };
        CHECK_FALSE(P25Roaming::decodeTalkerSuid(unitZero, sizeof(unitZero), 0U, talker));
        CHECK_FALSE(P25Roaming::decodeTalkerSuid(wacnZero, sizeof(wacnZero), 0U, talker));
        CHECK_FALSE(P25Roaming::decodeTalkerSuid(wacnWide, sizeof(wacnWide), 0U, talker));
        CHECK_FALSE(P25Roaming::decodeTalkerSuid(unitZero, 7U, 0U, talker));
    }

    SECTION("RPTC_ACK_Bit_2") {
        // flags: alt diag port, roaming capable, talker SUID field = $C4; WACN $DEE00, System $13B, version 1
        const uint8_t expected[7U] = { 0xC4U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U };
        uint8_t payload[7U];
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, false, 1U, false, false, true) == 7U);
        CHECK(::memcmp(payload, expected, sizeof(expected)) == 0);

        bool capable = false;
        uint32_t netId = 0U;
        uint32_t sysId = 0U;
        bool confirmedGroup = true;
        bool talkerSuid = false;
        REQUIRE(P25Roaming::decodeConfigAck(expected, sizeof(expected), capable, netId, sysId, nullptr, nullptr, nullptr, &confirmedGroup,
            &talkerSuid));
        CHECK(capable);
        CHECK(talkerSuid);
        CHECK_FALSE(confirmedGroup);

        // both talker SUID field and confirmed group calls (with unit call control): alt diag, capable, unit call,
        //  confirmed group, talker SUID = $EC
        const uint8_t both[7U] = { 0xECU, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U };
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, true, 1U, false, true, true) == 7U);
        CHECK(::memcmp(payload, both, sizeof(both)) == 0);
        confirmedGroup = false;
        talkerSuid = false;
        bool unitCall = false;
        REQUIRE(P25Roaming::decodeConfigAck(both, sizeof(both), capable, netId, sysId, &unitCall, nullptr, nullptr, &confirmedGroup,
            &talkerSuid));
        CHECK(unitCall);
        CHECK(confirmedGroup);
        CHECK(talkerSuid);

        // confirmed group calls alone ($E8) do not carry the field
        const uint8_t confirmedOnly[7U] = { 0xE8U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U };
        REQUIRE(P25Roaming::decodeConfigAck(confirmedOnly, sizeof(confirmedOnly), capable, netId, sysId, nullptr, nullptr, nullptr,
            &confirmedGroup, &talkerSuid));
        CHECK(confirmedGroup);
        CHECK_FALSE(talkerSuid);

        // without the bit, and from a master that is not capable, no field is carried
        const uint8_t without[7U] = { 0xC0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U };
        REQUIRE(P25Roaming::decodeConfigAck(without, sizeof(without), capable, netId, sysId, nullptr, nullptr, nullptr, nullptr, &talkerSuid));
        CHECK_FALSE(talkerSuid);
        const uint8_t legacy[1U] = { 0x84U };
        talkerSuid = true;
        REQUIRE(P25Roaming::decodeConfigAck(legacy, sizeof(legacy), capable, netId, sysId, nullptr, nullptr, nullptr, nullptr, &talkerSuid));
        CHECK_FALSE(capable);
        CHECK_FALSE(talkerSuid);

        // a master that is not capable sends the one byte form whatever is asked
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), false, 0xDEE00U, 0x13BU, false, 1U, false, false, true) == 1U);
        CHECK(payload[0U] == 0x80U);
    }
}

TEST_CASE("P25 roaming group call permission in the serving registration response", "[p25][network][roaming][codec][gcall]")
{
    // a successful 21-byte SERVING_REG_RSP built by hand: header, SUID, result 0, expires 18000 ($00004650), access 1
    //  (full) and the flags octet; bit 7 radio inhibited, bit 6 no non-emergency group calls, bit 5 no emergency group
    //  calls, bits 4 - 0 reserved
    auto response = [](uint8_t flags) {
        return bytes({ HDR, SUID_BYTES, { 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x01U, flags } });
    };
    auto message = []() {
        RoamingMessage msg = baseMessage(NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        msg.result = RoamResult::SUCCESS;
        msg.expires = 18000U;
        msg.access = RoamAccess::FULL;
        return msg;
    };

    SECTION("Known_Answer_Flags") {
        // u-gcall 3 (both) leaves the octet clear, so the response is the one sent before the attribute was carried
        struct Vector { uint8_t groupCall; bool inhibited; uint8_t flags; };
        const Vector vectors[] = {
            { RoamGroupCall::BOTH, false, 0x00U },
            { RoamGroupCall::EMERGENCY, false, 0x40U },
            { RoamGroupCall::NON_EMERGENCY, false, 0x20U },
            { RoamGroupCall::NONE, false, 0x60U },
            { RoamGroupCall::NONE, true, 0xE0U },
            { RoamGroupCall::EMERGENCY, true, 0xC0U }
        };

        for (const Vector& v : vectors) {
            INFO("groupCall " << (uint32_t)v.groupCall << " inhibited " << v.inhibited);
            RoamingMessage msg = message();
            msg.flags = (uint8_t)((v.inhibited ? ROAM_FLAG_RADIO_INHIBITED : 0U) | P25Roaming::groupCallFlags(v.groupCall));
            const std::vector<uint8_t> expected = response(v.flags);
            CHECK(encodeMessage(msg) == expected);

            RoamingMessage out;
            REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, expected.data(), (uint32_t)expected.size(), out) == RoamDecode::OK);
            CHECK(P25Roaming::groupCallPermission(out.flags) == v.groupCall);
            CHECK(((out.flags & ROAM_FLAG_RADIO_INHIBITED) != 0U) == v.inhibited);
        }
    }

    SECTION("Profile_Form_Carries_The_Same_Octet") {
        // 27-byte form: u-ucall 3, u-upri 0, u-dup 0, u-sec 0, u-availcheck 3, u-prefsetup 0 after the flags octet
        RoamingMessage msg = message();
        msg.hasUnitProfile = true;
        msg.unitProfile.unitCall = RoamUnitCall::BOTH;
        msg.unitProfile.groupCall = RoamGroupCall::NON_EMERGENCY;
        msg.flags = P25Roaming::groupCallFlags(msg.unitProfile.groupCall);
        const std::vector<uint8_t> expected = bytes({ HDR, SUID_BYTES, { 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x01U, 0x20U },
            { 0x03U, 0x00U, 0x00U, 0x00U, 0x03U, 0x00U } });
        CHECK(encodeMessage(msg) == expected);

        RoamingMessage out;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, expected.data(), (uint32_t)expected.size(), out) == RoamDecode::OK);
        CHECK(out.hasUnitProfile);
        CHECK(P25Roaming::groupCallPermission(out.flags) == RoamGroupCall::NON_EMERGENCY);
        // the profile octets do not carry u-gcall; the decoded profile holds the absent value
        CHECK(out.unitProfile.groupCall == RoamGroupCall::BOTH);
    }

    SECTION("Reserved_Bits_Still_Refused") {
        for (uint8_t flags : { (uint8_t)0x10U, (uint8_t)0x01U, (uint8_t)0x7FU, (uint8_t)0xF1U }) {
            INFO("flags " << (uint32_t)flags);
            const std::vector<uint8_t> bad = response(flags);
            RoamingMessage out;
            CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, bad.data(), (uint32_t)bad.size(), out) == RoamDecode::OUT_OF_RANGE);
            RoamingMessage msg = message();
            msg.flags = flags;
            CHECK(encodeMessage(msg).empty());
        }

        // a profile stating an undefined u-gcall is refused by the encoder, as every other out-of-range attribute is
        RoamingMessage msg = message();
        msg.hasUnitProfile = true;
        msg.unitProfile.groupCall = 4U;
        CHECK(encodeMessage(msg).empty());
    }

    SECTION("Permission_Helpers") {
        CHECK(P25Roaming::groupCallFlags(RoamGroupCall::BOTH) == 0x00U);
        CHECK(P25Roaming::groupCallFlags(4U) == 0x00U);
        CHECK(P25Roaming::groupCallFlags(0xFFU) == 0x00U);
        CHECK(P25Roaming::groupCallPermission(0x00U) == RoamGroupCall::BOTH);
        CHECK(P25Roaming::groupCallPermission(0x80U) == RoamGroupCall::BOTH);

        CHECK(P25Roaming::groupCallPermitted(RoamGroupCall::BOTH, false));
        CHECK(P25Roaming::groupCallPermitted(RoamGroupCall::BOTH, true));
        CHECK(P25Roaming::groupCallPermitted(RoamGroupCall::NON_EMERGENCY, false));
        CHECK_FALSE(P25Roaming::groupCallPermitted(RoamGroupCall::NON_EMERGENCY, true));
        CHECK_FALSE(P25Roaming::groupCallPermitted(RoamGroupCall::EMERGENCY, false));
        CHECK(P25Roaming::groupCallPermitted(RoamGroupCall::EMERGENCY, true));
        CHECK_FALSE(P25Roaming::groupCallPermitted(RoamGroupCall::NONE, false));
        CHECK_FALSE(P25Roaming::groupCallPermitted(RoamGroupCall::NONE, true));
    }

    SECTION("RPTC_ACK_Bit_1") {
        // flags: alt diag port, roaming capable, group call permission = $C2; WACN $DEE00, System $13B, version 1
        const uint8_t expected[7U] = { 0xC2U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U };
        uint8_t payload[7U];
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, false, 1U, false, false, false, true) == 7U);
        CHECK(::memcmp(payload, expected, sizeof(expected)) == 0);

        bool capable = false;
        uint32_t netId = 0U;
        uint32_t sysId = 0U;
        bool talkerSuid = true;
        bool groupCallPermission = false;
        REQUIRE(P25Roaming::decodeConfigAck(expected, sizeof(expected), capable, netId, sysId, nullptr, nullptr, nullptr, nullptr,
            &talkerSuid, &groupCallPermission));
        CHECK(capable);
        CHECK(groupCallPermission);
        CHECK_FALSE(talkerSuid);

        // every capability together: alt diag, capable, unit call, system WUID, confirmed group, talker SUID, group call
        //  permission = $FE
        const uint8_t all[7U] = { 0xFEU, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U };
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, true, 1U, true, true, true, true) == 7U);
        CHECK(::memcmp(payload, all, sizeof(all)) == 0);

        // without the bit (an older master), from a master that is not capable, and from a 6-byte payload, none
        const uint8_t without[7U] = { 0xC4U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U };
        groupCallPermission = true;
        REQUIRE(P25Roaming::decodeConfigAck(without, sizeof(without), capable, netId, sysId, nullptr, nullptr, nullptr, nullptr, nullptr,
            &groupCallPermission));
        CHECK_FALSE(groupCallPermission);
        const uint8_t legacy[1U] = { 0x82U };
        groupCallPermission = true;
        REQUIRE(P25Roaming::decodeConfigAck(legacy, sizeof(legacy), capable, netId, sysId, nullptr, nullptr, nullptr, nullptr, nullptr,
            &groupCallPermission));
        CHECK_FALSE(capable);
        CHECK_FALSE(groupCallPermission);
        const uint8_t v1[6U] = { 0xC0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU };
        groupCallPermission = true;
        REQUIRE(P25Roaming::decodeConfigAck(v1, sizeof(v1), capable, netId, sysId, nullptr, nullptr, nullptr, nullptr, nullptr,
            &groupCallPermission));
        CHECK_FALSE(groupCallPermission);

        // the master never answers the bit when not capable
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), false, 0xDEE00U, 0x13BU, false, 1U, false, false, false, true) == 1U);
        CHECK(payload[0U] == CONFIG_ACK_ALT_DIAG_PORT);
    }

    SECTION("RPTC_JSON_Member") {
        // a roaming object offers the bits; an identity-only object does not
        json::object roam = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 0x01U);
        REQUIRE(roam.find("groupCallPermission") != roam.end());
        CHECK(roam["groupCallPermission"].get<uint32_t>() == ROAM_CONFIG_GROUP_CALL_PERMISSION_VERSION);
        json::object identityOnly = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 0x01U, false);
        CHECK(identityOnly.find("groupCallPermission") == identityOnly.end());

        json::object config = json::object();
        config["p25Roaming"].set<json::object>(roam);
        RoamingPeerConfig built;
        REQUIRE(P25Roaming::parseConfig(config, built));
        CHECK(built.groupCallPermission);

        // an older peer's object (no member) offers nothing; a later version is an offer; a non-number is refused, and
        //  an identity-only object offers nothing whatever it carries
        struct Case { const char* text; bool parsed; bool offered; };
        const Case cases[] = {
            { "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1 }}", true, false },
            { "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"groupCallPermission\": 0 }}", true, false },
            { "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"groupCallPermission\": 2 }}", true, true },
            { "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"groupCallPermission\": \"1\" }}", false, false },
            { "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"roaming\": false, \"groupCallPermission\": 1 }}", true, false }
        };
        for (const Case& c : cases) {
            INFO(c.text);
            json::value v;
            REQUIRE(json::parse(v, std::string(c.text)).empty());
            RoamingPeerConfig peer;
            CHECK(P25Roaming::parseConfig(v.get<json::object>(), peer) == c.parsed);
            if (c.parsed) {
                CHECK(peer.groupCallPermission == c.offered);
            }
        }
    }
}

TEST_CASE("P25 roaming host visitor WUID ranges codec", "[p25][network][roaming][codec][wuidranges]")
{
    // sub-function 0x17: odd, so a peer that does not know it drops it instead of answering a general response
    CHECK(NET_SUBFUNC::ROAM_HOST_WUID_RANGES == 0x17U);
    CHECK_FALSE(P25Roaming::isRequest(NET_SUBFUNC::ROAM_HOST_WUID_RANGES));
    CHECK(P25Roaming::messageLength(NET_SUBFUNC::ROAM_HOST_WUID_RANGES) == 0U);

    // hand-built: version 1, hop count 8, transaction ID 0, range count 2, then 9000000 - 9000010 ($895440 - $89544A)
    //  and 9100000 - 9100010 ($8ADAE0 - $8ADAEA), each WUID 3 octets big-endian
    const uint8_t twoRanges[] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U,
        0x89U, 0x54U, 0x40U, 0x89U, 0x54U, 0x4AU,
        0x8AU, 0xDAU, 0xE0U, 0x8AU, 0xDAU, 0xEAU };
    WuidRange a;
    a.start = 9000000U;
    a.end = 9000010U;
    WuidRange b;
    b.start = 9100000U;
    b.end = 9100010U;

    SECTION("Known_Answer_Encode_And_Decode") {
        uint8_t buffer[MSG_ROAM_HOST_WUID_RANGES_MAX_LEN];
        REQUIRE(P25Roaming::encodeHostWuidRanges(1U, { a, b }, buffer, sizeof(buffer)) == sizeof(twoRanges));
        CHECK(::memcmp(buffer, twoRanges, sizeof(twoRanges)) == 0);

        std::vector<WuidRange> ranges;
        REQUIRE(P25Roaming::decodeHostWuidRanges(twoRanges, sizeof(twoRanges), ranges) == RoamDecode::OK);
        REQUIRE(ranges.size() == 2U);
        CHECK(ranges[0U] == a);
        CHECK(ranges[1U] == b);
    }

    SECTION("No_Ranges_Is_Seven_Octets") {
        const uint8_t none[] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U };
        uint8_t buffer[MSG_ROAM_HOST_WUID_RANGES_MAX_LEN];
        REQUIRE(P25Roaming::encodeHostWuidRanges(1U, {}, buffer, sizeof(buffer)) == sizeof(none));
        CHECK(::memcmp(buffer, none, sizeof(none)) == 0);

        std::vector<WuidRange> ranges = { a };
        REQUIRE(P25Roaming::decodeHostWuidRanges(none, sizeof(none), ranges) == RoamDecode::OK);
        CHECK(ranges.empty());
    }

    SECTION("Truncated_Padded_And_Short_Rejected_Without_Output") {
        const std::vector<WuidRange> before = { a };
        for (uint32_t len = 0U; len < sizeof(twoRanges); len++) {
            INFO("length " << len);
            std::vector<WuidRange> ranges = before;
            CHECK(P25Roaming::decodeHostWuidRanges(twoRanges, len, ranges) == RoamDecode::MALFORMED_LENGTH);
            CHECK(ranges == before);
        }

        uint8_t padded[sizeof(twoRanges) + 1U];
        ::memcpy(padded, twoRanges, sizeof(twoRanges));
        padded[sizeof(twoRanges)] = 0x00U;
        std::vector<WuidRange> ranges = before;
        CHECK(P25Roaming::decodeHostWuidRanges(padded, sizeof(padded), ranges) == RoamDecode::MALFORMED_LENGTH);
        CHECK(ranges == before);
        CHECK(P25Roaming::decodeHostWuidRanges(nullptr, sizeof(twoRanges), ranges) == RoamDecode::MALFORMED_LENGTH);

        // the encoder needs room for every range
        uint8_t buffer[MSG_ROAM_HOST_WUID_RANGES_MAX_LEN];
        CHECK(P25Roaming::encodeHostWuidRanges(1U, { a, b }, buffer, sizeof(twoRanges) - 1U) == 0U);
        CHECK(P25Roaming::encodeHostWuidRanges(1U, { a, b }, nullptr, sizeof(buffer)) == 0U);
    }

    SECTION("Version_Checked") {
        uint8_t bad[sizeof(twoRanges)];
        ::memcpy(bad, twoRanges, sizeof(twoRanges));
        bad[0U] = 0x00U;
        std::vector<WuidRange> ranges;
        CHECK(P25Roaming::decodeHostWuidRanges(bad, sizeof(bad), ranges) == RoamDecode::BAD_VERSION);
        bad[0U] = ROAM_VERSION + 1U;
        CHECK(P25Roaming::decodeHostWuidRanges(bad, sizeof(bad), ranges) == RoamDecode::BAD_VERSION);

        uint8_t buffer[MSG_ROAM_HOST_WUID_RANGES_MAX_LEN];
        CHECK(P25Roaming::encodeHostWuidRanges(0U, { a }, buffer, sizeof(buffer)) == 0U);
    }

    SECTION("Range_Count_Capped") {
        // the most ranges: 7 + 16 x 6 = 103 octets
        CHECK(MSG_ROAM_HOST_WUID_RANGES_MAX_LEN == 103U);
        std::vector<WuidRange> most;
        for (uint32_t i = 0U; i < ROAM_HOST_WUID_RANGES_MAX; i++) {
            WuidRange r;
            r.start = 1000U + i * 10U;
            r.end = r.start + 5U;
            most.push_back(r);
        }

        uint8_t buffer[MSG_ROAM_HOST_WUID_RANGES_MAX_LEN + ROAM_HOST_WUID_RANGE_LEN];
        REQUIRE(P25Roaming::encodeHostWuidRanges(1U, most, buffer, sizeof(buffer)) == MSG_ROAM_HOST_WUID_RANGES_MAX_LEN);
        std::vector<WuidRange> ranges;
        REQUIRE(P25Roaming::decodeHostWuidRanges(buffer, MSG_ROAM_HOST_WUID_RANGES_MAX_LEN, ranges) == RoamDecode::OK);
        CHECK(ranges == most);

        // one past the most is refused by both ends, whatever the length says
        std::vector<WuidRange> tooMany = most;
        WuidRange extra;
        extra.start = 5000U;
        extra.end = 5000U;
        tooMany.push_back(extra);
        CHECK(P25Roaming::encodeHostWuidRanges(1U, tooMany, buffer, sizeof(buffer)) == 0U);

        ::memcpy(buffer + MSG_ROAM_HOST_WUID_RANGES_MAX_LEN, buffer + MSG_ROAM_HOST_WUID_RANGES_HDR_LEN, ROAM_HOST_WUID_RANGE_LEN);
        buffer[6U] = (uint8_t)(ROAM_HOST_WUID_RANGES_MAX + 1U);
        ranges = most;
        CHECK(P25Roaming::decodeHostWuidRanges(buffer, sizeof(buffer), ranges) == RoamDecode::OUT_OF_RANGE);
        CHECK(ranges == most);
        buffer[6U] = 0xFFU;
        CHECK(P25Roaming::decodeHostWuidRanges(buffer, sizeof(buffer), ranges) == RoamDecode::OUT_OF_RANGE);
    }

    SECTION("Ranges_Bounded_To_Assignable_Addresses") {
        // first WUID $000000 (no one), first above last, and a last WUID of $FFFFFC (the FNE, reserved) are refused;
        //  $000001 - $FFFFFB, the whole assignable space, is accepted
        struct Case { uint32_t start; uint32_t end; bool valid; };
        const Case cases[] = {
            { 0x000000U, 0x000010U, false },
            { 0x000011U, 0x000010U, false },
            { 0x000100U, 0xFFFFFCU, false },
            { 0xFFFFFCU, 0xFFFFFFU, false },
            { 0x000001U, 0xFFFFFBU, true },
            { 0xFFFFFBU, 0xFFFFFBU, true }
        };
        for (const Case& c : cases) {
            INFO("range " << c.start << " - " << c.end);
            uint8_t msg[MSG_ROAM_HOST_WUID_RANGES_HDR_LEN + ROAM_HOST_WUID_RANGE_LEN] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U };
            SET_UINT24(c.start, msg, 7U);
            SET_UINT24(c.end, msg, 10U);
            std::vector<WuidRange> ranges = { a };
            CHECK((P25Roaming::decodeHostWuidRanges(msg, sizeof(msg), ranges) == RoamDecode::OK) == c.valid);
            CHECK(ranges.size() == 1U);
            if (!c.valid) {
                CHECK(ranges[0U] == a);
            }

            WuidRange r;
            r.start = c.start;
            r.end = c.end;
            uint8_t buffer[MSG_ROAM_HOST_WUID_RANGES_MAX_LEN];
            CHECK((P25Roaming::encodeHostWuidRanges(1U, { r }, buffer, sizeof(buffer)) != 0U) == c.valid);
        }

        // one bad range spoils the whole message
        uint8_t msg[sizeof(twoRanges)];
        ::memcpy(msg, twoRanges, sizeof(twoRanges));
        SET_UINT24(0xFFFFFDU, msg, 16U);
        std::vector<WuidRange> ranges;
        CHECK(P25Roaming::decodeHostWuidRanges(msg, sizeof(msg), ranges) == RoamDecode::OUT_OF_RANGE);
        CHECK(ranges.empty());
    }

    SECTION("Merge_Sorts_And_Joins") {
        WuidRange r1; r1.start = 9100000U; r1.end = 9100010U;
        WuidRange r2; r2.start = 9000000U; r2.end = 9000010U;
        WuidRange r3; r3.start = 9000005U; r3.end = 9000020U;      // overlaps r2
        WuidRange r4; r4.start = 9000021U; r4.end = 9000030U;      // adjoins r3
        WuidRange r5; r5.start = 9000032U; r5.end = 9000040U;      // one WUID apart: kept apart
        WuidRange bad; bad.start = 0U; bad.end = 10U;
        const std::vector<WuidRange> merged = P25Roaming::mergeWuidRanges({ r1, r2, r3, r4, r5, bad });
        REQUIRE(merged.size() == 3U);
        CHECK(merged[0U].start == 9000000U);
        CHECK(merged[0U].end == 9000030U);
        CHECK(merged[1U] == r5);
        CHECK(merged[2U] == r1);

        WuidRange inside; inside.start = 9100002U; inside.end = 9100003U;
        CHECK(P25Roaming::mergeWuidRanges({ r1, inside }) == std::vector<WuidRange>({ r1 }));
        CHECK(P25Roaming::mergeWuidRanges({}).empty());
    }

    SECTION("RPTC_JSON_Member") {
        // asked for only with roaming: a host asking adds the member; a roaming object without the flag, and an
        //  identity-only object, are as before
        json::object asked = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 0x01U, true, true, true, 9000000U, 9000010U, true);
        REQUIRE(asked.find("wuidRanges") != asked.end());
        CHECK(asked["wuidRanges"].get<uint32_t>() == ROAM_CONFIG_WUID_RANGES_VERSION);
        json::object plain = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 0x01U, true, true, true, 9000000U, 9000010U);
        CHECK(plain.find("wuidRanges") == plain.end());
        json::object identityOnly = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 0x01U, false, false, false, 0U, 0U, true);
        CHECK(identityOnly.find("wuidRanges") == identityOnly.end());

        json::object config = json::object();
        config["p25Roaming"].set<json::object>(asked);
        RoamingPeerConfig built;
        REQUIRE(P25Roaming::parseConfig(config, built));
        CHECK(built.wuidRanges);
        CHECK(built.wuidStart == 9000000U);
        CHECK(built.wuidEnd == 9000010U);

        struct Case { const char* text; bool parsed; bool offered; };
        const Case cases[] = {
            { "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1 }}", true, false },
            { "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"wuidRanges\": 0 }}", true, false },
            { "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"wuidRanges\": 2 }}", true, true },
            { "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"wuidRanges\": \"1\" }}", false, false },
            { "{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"roaming\": false, \"wuidRanges\": 1 }}", true, false }
        };
        for (const Case& c : cases) {
            INFO(c.text);
            json::value v;
            REQUIRE(json::parse(v, std::string(c.text)).empty());
            RoamingPeerConfig peer;
            CHECK(P25Roaming::parseConfig(v.get<json::object>(), peer) == c.parsed);
            if (c.parsed) {
                CHECK(peer.wuidRanges == c.offered);
            }
        }
    }
}
