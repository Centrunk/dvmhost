// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "host/Defines.h"
#include "common/p25/P25Defines.h"
#include "host/p25/lookups/P25WuidLookup.h"

#include <catch2/catch_test_macros.hpp>

using namespace p25::lookups;

namespace {
    P25WuidLookup::SUID suid(uint32_t sysId, uint32_t unitId)
    {
        P25WuidLookup::SUID ret;
        ret.netId = 0xBB800U;
        ret.sysId = sysId;
        ret.unitId = unitId;
        return ret;
    }
}

TEST_CASE("P25 WUID lookup range validation", "[p25][roaming][wuid]") {
    CHECK_FALSE(P25WuidLookup::validRange(0U, 10U));
    CHECK_FALSE(P25WuidLookup::validRange(20U, 10U));
    CHECK_FALSE(P25WuidLookup::validRange(100U, p25::defines::WUID_FNE));
    CHECK(P25WuidLookup::validRange(100U, 100U));
    CHECK(P25WuidLookup::validRange(1U, p25::defines::WUID_FNE - 1U));
}

TEST_CASE("P25 WUID lookup is inert without a pool", "[p25][roaming][wuid]") {
    P25WuidLookup lookup;
    CHECK(lookup.poolStart() == 0U);
    CHECK_FALSE(lookup.isPoolWuid(0U));
    CHECK_FALSE(lookup.isPoolWuid(9000000U));
    CHECK(lookup.allocate(suid(0x002U, 1001U)) == 0U);
    CHECK_FALSE(lookup.setPool(0U, 10U));
    CHECK(lookup.poolStart() == 0U);
}

TEST_CASE("P25 WUID lookup allocation", "[p25][roaming][wuid]") {
    P25WuidLookup lookup;
    REQUIRE(lookup.setPool(9000000U, 9000002U));

    SECTION("Boundaries") {
        CHECK_FALSE(lookup.isPoolWuid(8999999U));
        CHECK(lookup.isPoolWuid(9000000U));
        CHECK(lookup.isPoolWuid(9000002U));
        CHECK_FALSE(lookup.isPoolWuid(9000003U));
    }

    SECTION("Lowest_Free_And_Reregistration") {
        CHECK(lookup.allocate(suid(0x002U, 1001U)) == 9000000U);
        CHECK(lookup.allocate(suid(0x003U, 1001U)) == 9000001U);
        CHECK(lookup.allocate(suid(0x002U, 1001U)) == 9000000U);
        CHECK(lookup.count() == 2U);
    }

    SECTION("Exhaustion_And_Reuse") {
        CHECK(lookup.allocate(suid(0x002U, 1U)) == 9000000U);
        CHECK(lookup.allocate(suid(0x002U, 2U)) == 9000001U);
        CHECK(lookup.allocate(suid(0x002U, 3U)) == 9000002U);
        CHECK(lookup.allocate(suid(0x002U, 4U)) == 0U);

        CHECK(lookup.release(9000001U));
        CHECK_FALSE(lookup.release(9000001U));
        CHECK(lookup.allocate(suid(0x002U, 4U)) == 9000001U);
    }

    SECTION("Bidirectional_Lookup") {
        const uint32_t wuid = lookup.allocate(suid(0x2A5U, 0x0F4240U));
        REQUIRE(wuid == 9000000U);

        uint32_t found = 0U;
        CHECK(lookup.findBySuid(suid(0x2A5U, 0x0F4240U), found));
        CHECK(found == wuid);
        CHECK_FALSE(lookup.findBySuid(suid(0x2A6U, 0x0F4240U), found));

        P25WuidLookup::SUID back;
        REQUIRE(lookup.findByWuid(wuid, back));
        CHECK(back.netId == 0xBB800U);
        CHECK(back.sysId == 0x2A5U);
        CHECK(back.unitId == 0x0F4240U);
        CHECK_FALSE(lookup.findByWuid(9000001U, back));
    }

    SECTION("Release_Unknown_And_Clear") {
        CHECK_FALSE(lookup.release(1234U));
        lookup.allocate(suid(0x002U, 1U));
        lookup.clear();
        CHECK(lookup.poolStart() == 0U);
        CHECK(lookup.count() == 0U);
    }
}

TEST_CASE("P25 WUID lookup single-ID pool", "[p25][roaming][wuid]") {
    P25WuidLookup lookup;
    REQUIRE(lookup.setPool(500U, 500U));
    CHECK(lookup.allocate(suid(0x002U, 1U)) == 500U);
    CHECK(lookup.allocate(suid(0x002U, 2U)) == 0U);
}

TEST_CASE("P25 WUID lookup reports free pool space without allocating", "[p25][roaming][wuid]") {
    P25WuidLookup lookup;
    const P25WuidLookup::SUID a = { 0xBB800U, 0x002U, 1001U };
    const P25WuidLookup::SUID b = { 0xBB800U, 0x002U, 1002U };

    CHECK_FALSE(lookup.canAllocate(a));
    REQUIRE(lookup.setPool(9000000U, 9000000U));
    CHECK(lookup.canAllocate(a));
    CHECK(lookup.count() == 0U);

    REQUIRE(lookup.allocate(a) == 9000000U);
    CHECK(lookup.canAllocate(a));
    CHECK_FALSE(lookup.canAllocate(b));
}

TEST_CASE("P25 WUID lookup knows the configured range independently of the pool", "[p25][roaming][wuid]") {
    P25WuidLookup lookup;

    // no range configured
    CHECK_FALSE(lookup.isKnownRangeWuid(0U));
    CHECK_FALSE(lookup.isKnownRangeWuid(100U));

    // an invalid range is refused and keeps none
    CHECK_FALSE(lookup.setKnownRange(0U, 10U));
    CHECK_FALSE(lookup.setKnownRange(20U, 10U));
    CHECK_FALSE(lookup.setKnownRange(100U, p25::defines::WUID_FNE));
    CHECK_FALSE(lookup.isKnownRangeWuid(5U));

    // both ends are inside, the addresses beside them are not
    REQUIRE(lookup.setKnownRange(100U, 110U));
    CHECK_FALSE(lookup.isKnownRangeWuid(99U));
    CHECK(lookup.isKnownRangeWuid(100U));
    CHECK(lookup.isKnownRangeWuid(105U));
    CHECK(lookup.isKnownRangeWuid(110U));
    CHECK_FALSE(lookup.isKnownRangeWuid(111U));

    // the range is not a pool: nothing is allocated from it, and it is not a pool address
    CHECK_FALSE(lookup.isPoolWuid(105U));
    CHECK(lookup.allocate(suid(0x002U, 1U)) == 0U);

    // the pool and its assignments come and go without touching the range
    REQUIRE(lookup.setPool(200U, 210U));
    CHECK(lookup.isKnownRangeWuid(105U));
    CHECK_FALSE(lookup.isKnownRangeWuid(205U));
    lookup.clear();
    CHECK(lookup.isKnownRangeWuid(105U));

    // a later invalid range drops it
    CHECK_FALSE(lookup.setKnownRange(0U, 0U));
    CHECK_FALSE(lookup.isKnownRangeWuid(105U));
}

TEST_CASE("P25 WUID lookup keeps the ranges the FNE reported for the login they came on", "[p25][roaming][wuid][wuidranges]") {
    P25WuidLookup lookup;

    // nothing reported
    CHECK_FALSE(lookup.isSystemRangeWuid(105U, 0U));
    CHECK(lookup.systemRangeCount() == 0U);

    // invalid ranges are not kept; both ends of a kept range are inside, the addresses beside them are not
    lookup.setSystemRanges({ { 100U, 110U }, { 0U, 10U }, { 30U, 20U }, { 300U, p25::defines::WUID_FNE }, { 500U, 500U } }, 3U);
    CHECK(lookup.systemRangeCount() == 2U);
    CHECK_FALSE(lookup.isSystemRangeWuid(99U, 3U));
    CHECK(lookup.isSystemRangeWuid(100U, 3U));
    CHECK(lookup.isSystemRangeWuid(110U, 3U));
    CHECK_FALSE(lookup.isSystemRangeWuid(111U, 3U));
    CHECK(lookup.isSystemRangeWuid(500U, 3U));
    CHECK_FALSE(lookup.isSystemRangeWuid(5U, 3U));
    CHECK_FALSE(lookup.isSystemRangeWuid(305U, 3U));

    // ranges reported on another login are not consulted
    CHECK_FALSE(lookup.isSystemRangeWuid(105U, 4U));
    CHECK_FALSE(lookup.isSystemRangeWuid(105U, 2U));

    // the pool, its assignments and the configured range are independent of them
    REQUIRE(lookup.setPool(200U, 210U));
    REQUIRE(lookup.setKnownRange(200U, 210U));
    CHECK(lookup.isSystemRangeWuid(105U, 3U));
    CHECK_FALSE(lookup.isSystemRangeWuid(205U, 3U));
    CHECK_FALSE(lookup.isKnownRangeWuid(105U));
    CHECK_FALSE(lookup.isPoolWuid(105U));
    lookup.clear();
    CHECK(lookup.isSystemRangeWuid(105U, 3U));

    // a later report replaces them; an empty one withdraws them
    lookup.setSystemRanges({ { 700U, 710U } }, 3U);
    CHECK_FALSE(lookup.isSystemRangeWuid(105U, 3U));
    CHECK(lookup.isSystemRangeWuid(705U, 3U));
    lookup.setSystemRanges({}, 3U);
    CHECK_FALSE(lookup.isSystemRangeWuid(705U, 3U));
    CHECK(lookup.systemRangeCount() == 0U);
}
