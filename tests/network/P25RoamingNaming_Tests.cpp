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
#include "common/network/BaseNetwork.h"
#include "common/network/roaming/P25RoamingNaming.h"
#include "common/p25/P25Defines.h"
#include "common/p25/lc/tsbk/IOSP_CALL_ALRT.h"
#include "common/p25/lc/tsbk/IOSP_GRP_VCH.h"
#include "common/p25/lc/tsbk/IOSP_UU_VCH.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    /**
     * @brief Builds a P25 network message header from hand-written octets (layout in BaseNetwork.cpp
     *  createP25_MessageHdr()).
     * @param srcId Source address (octets 5 - 7).
     * @param dstId Destination address (octets 8 - 10).
     * @param sysId System ID (octets 11 - 12).
     * @param controlByte Control octet (octet 14).
     * @param netId WACN ID (octets 16 - 18).
     * @returns std::vector<uint8_t> 24 octet header.
     */
    std::vector<uint8_t> header(uint32_t srcId, uint32_t dstId, uint32_t sysId, uint8_t controlByte, uint32_t netId)
    {
        std::vector<uint8_t> h(24U, 0x00U);
        h[0U] = 'P'; h[1U] = '2'; h[2U] = '5'; h[3U] = 'D';
        h[5U] = (uint8_t)(srcId >> 16); h[6U] = (uint8_t)(srcId >> 8); h[7U] = (uint8_t)srcId;
        h[8U] = (uint8_t)(dstId >> 16); h[9U] = (uint8_t)(dstId >> 8); h[10U] = (uint8_t)dstId;
        h[11U] = (uint8_t)(sysId >> 8); h[12U] = (uint8_t)sysId;
        h[14U] = controlByte;
        h[16U] = (uint8_t)(netId >> 16); h[17U] = (uint8_t)(netId >> 8); h[18U] = (uint8_t)netId;
        return h;
    }

    /**
     * @brief Local alias resolver that records every ID it is asked for.
     */
    struct RecordingResolver {
        std::vector<uint32_t> asked;            //!< IDs looked up, in order.

        /**
         * @brief Gets a resolver bound to this recorder.
         * @returns P25RoamingNaming::Resolver Resolver giving "alias:<decimal ID>".
         */
        P25RoamingNaming::Resolver fn()
        {
            return [this](uint32_t id) {
                asked.push_back(id);
                return "alias:" + std::to_string(id);
            };
        }
    };
} // namespace

TEST_CASE("P25RoamingNaming formats a SUID and a SGID in the log line notation", "[p25][roaming][naming][sysview]")
{
    CHECK(P25RoamingNaming::suid(0xDEE00U, 0x911U, 0x00235BU) == "$DEE00.$911.$00235B");
    CHECK(P25RoamingNaming::suid(0x00001U, 0x001U, 0x000001U) == "$00001.$001.$000001");
    CHECK(P25RoamingNaming::suid(0xFFFFFU, 0xFFFU, 0xFFFFFFU) == "$FFFFF.$FFF.$FFFFFF");
    CHECK(P25RoamingNaming::sgid(0xDEE00U, 0x911U, 0x01F4U) == "$DEE00.$911.$01F4");
    CHECK(P25RoamingNaming::sgid(0xFFFFFU, 0xFFFU, 0xFFFFU) == "$FFFFF.$FFF.$FFFF");

    // only the defined field widths are printed
    CHECK(P25RoamingNaming::suid(0x1FFFFFU, 0x1FFFU, 0x1FFFFFFU) == "$FFFFF.$FFF.$FFFFFF");
    CHECK(P25RoamingNaming::sgid(0xDEE00U, 0x911U, 0x101F4U) == "$DEE00.$911.$01F4");
}

TEST_CASE("P25RoamingNaming names a party named by home identity by its full identity and never looks it up", "[p25][roaming][naming][sysview]")
{
    RecordingResolver rid;
    RecordingResolver tg;

    SECTION("Unflagged_Parties_Resolved_Locally") {
        const std::vector<uint8_t> h = header(2001U, 500U, 0x13BU, 0x00U, 0xDEE00U);
        CHECK(P25RoamingNaming::sourceName(h.data(), rid.fn()) == "alias:2001");
        CHECK(P25RoamingNaming::destinationName(h.data(), false, tg.fn()) == "alias:500");
        CHECK(rid.asked == std::vector<uint32_t>{ 2001U });
        CHECK(tg.asked == std::vector<uint32_t>{ 500U });
    }

    SECTION("Roaming_Talker_On_Own_Talkgroup") {
        const std::vector<uint8_t> h = header(0x00235BU, 500U, 0x911U, NET_CTRL_SRC_SUID, 0xDEE00U);
        CHECK(P25RoamingNaming::sourceName(h.data(), rid.fn()) == "$DEE00.$911.$00235B");
        CHECK(P25RoamingNaming::destinationName(h.data(), false, tg.fn()) == "alias:500");
        CHECK(rid.asked.empty());
        CHECK(tg.asked == std::vector<uint32_t>{ 500U });
    }

    SECTION("Group_Homed_Elsewhere") {
        const std::vector<uint8_t> h = header(0x00235BU, 0x01F4U, 0x911U, NET_CTRL_SRC_SUID | NET_CTRL_DST_SUID, 0xDEE00U);
        CHECK(P25RoamingNaming::sourceName(h.data(), rid.fn()) == "$DEE00.$911.$00235B");
        CHECK(P25RoamingNaming::destinationName(h.data(), false, tg.fn()) == "$DEE00.$911.$01F4");
        CHECK(rid.asked.empty());
        CHECK(tg.asked.empty());
    }

    SECTION("Own_Talker_To_Roaming_Unit") {
        // unit-to-unit from an own unit to a unit of DEE00.911: only the destination is flagged
        const std::vector<uint8_t> h = header(2001U, 0x00235BU, 0x911U, NET_CTRL_U2U | NET_CTRL_DST_SUID, 0xDEE00U);
        CHECK(P25RoamingNaming::sourceName(h.data(), rid.fn()) == "alias:2001");
        CHECK(P25RoamingNaming::destinationName(h.data(), true, rid.fn()) == "$DEE00.$911.$00235B");
        CHECK(rid.asked == std::vector<uint32_t>{ 2001U });
    }

    SECTION("Unit_Flag_Alone_Does_Not_Mean_Home_Identity") {
        const std::vector<uint8_t> h = header(2001U, 2002U, 0x13BU, NET_CTRL_U2U, 0xDEE00U);
        CHECK(P25RoamingNaming::destinationName(h.data(), true, rid.fn()) == "alias:2002");
        CHECK(rid.asked == std::vector<uint32_t>{ 2002U });
    }
}

TEST_CASE("P25RoamingNaming tells a unit-addressed trunking block from a group one", "[p25][roaming][naming][sysview]")
{
    using namespace p25::defines;

    p25::lc::tsbk::IOSP_UU_VCH unitVoice;
    p25::lc::tsbk::IOSP_CALL_ALRT callAlert;
    p25::lc::tsbk::IOSP_GRP_VCH groupVoice;
    CHECK(P25RoamingNaming::isUnitAddressedTSBK(&unitVoice));
    CHECK(P25RoamingNaming::isUnitAddressedTSBK(&callAlert));
    CHECK_FALSE(P25RoamingNaming::isUnitAddressedTSBK(&groupVoice));
    CHECK_FALSE(P25RoamingNaming::isUnitAddressedTSBK(nullptr));

    // a manufacturer block's opcode means something else
    unitVoice.setMFId(MFG_MOT);
    CHECK_FALSE(P25RoamingNaming::isUnitAddressedTSBK(&unitVoice));
}

TEST_CASE("P25RoamingNaming names a reported unit by full identity only when its home is known to be another system", "[p25][roaming][naming][sysview]")
{
    RecordingResolver rid;

    // home known to differ
    CHECK(P25RoamingNaming::unitName(0x00235BU, 0xDEE00U, 0x911U, 0xDEE00U, 0x13BU, rid.fn()) == "$DEE00.$911.$00235B");
    CHECK(rid.asked.empty());

    // same system, home not reported (roaming off) or own identity unknown: the old behaviour
    CHECK(P25RoamingNaming::unitName(2001U, 0xDEE00U, 0x13BU, 0xDEE00U, 0x13BU, rid.fn()) == "alias:2001");
    CHECK(P25RoamingNaming::unitName(2002U, 0U, 0U, 0xDEE00U, 0x13BU, rid.fn()) == "alias:2002");
    CHECK(P25RoamingNaming::unitName(2003U, 0xDEE00U, 0x911U, 0U, 0U, rid.fn()) == "alias:2003");
    CHECK(P25RoamingNaming::unitName(2004U, 0xDEE00U, 0U, 0xDEE00U, 0x13BU, rid.fn()) == "alias:2004");
    CHECK(rid.asked == std::vector<uint32_t>{ 2001U, 2002U, 2003U, 2004U });
}
