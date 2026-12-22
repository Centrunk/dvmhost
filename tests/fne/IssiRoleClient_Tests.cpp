// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */

#include <catch2/catch_test_macros.hpp>

#include "fne/network/issi/RoleClient.h"
#include "common/network/roaming/P25Roaming.h"

#include <cstdint>

using namespace network;
using namespace network::issi;
using namespace network::roaming;

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /** @brief ROAMING protocol version negotiated on the home link. */
    const uint8_t VERSION = 1U;

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Brings a ready role client up on an admitted home link at a login count.
     * @param client Role client.
     * @param loginCount Home link login count.
     */
    void loginReady(RoleClient& client, uint32_t loginCount)
    {
        RoleStatusNotice notice;
        client.setReady(true, notice);
        REQUIRE(client.sync(true, loginCount, true, VERSION, notice));
    }
} // namespace

TEST_CASE("ISSI gateway role client reports its status at an admitted login", "[fne][issi][isgw][role]")
{
    RoleClient client;
    RoleStatusNotice notice;

    SECTION("Ready_Before_Login_Sends_Nothing") {
        CHECK_FALSE(client.setReady(true, notice));
        CHECK_FALSE(client.linked());
        CHECK_FALSE(client.active());
    }

    SECTION("Admitted_Login_Reports_Standby_Without_Epoch") {
        client.setReady(true, notice);
        REQUIRE(client.sync(true, 1U, true, VERSION, notice));
        CHECK(notice.version == VERSION);
        CHECK(notice.ready);
        CHECK(notice.role == RoamIsgwRole::STANDBY);
        CHECK(notice.epoch == 0U);
        CHECK(client.linked());
        CHECK_FALSE(client.active());

        // the same login is reported once
        CHECK_FALSE(client.sync(true, 1U, true, VERSION, notice));
    }

    SECTION("Refused_Login_Reports_Nothing_And_Takes_No_Role") {
        client.setReady(true, notice);
        CHECK_FALSE(client.sync(true, 1U, false, VERSION, notice));
        CHECK_FALSE(client.linked());
        CHECK_FALSE(client.role(RoamIsgwRole::ACTIVE, 3U, notice));
        CHECK_FALSE(client.active());
    }

    SECTION("Not_Ready_Reports_Not_Ready") {
        REQUIRE(client.sync(true, 1U, true, VERSION, notice));
        CHECK_FALSE(notice.ready);
    }
}

TEST_CASE("ISSI gateway role client takes the role the home gives", "[fne][issi][isgw][role]")
{
    RoleClient client;
    RoleStatusNotice notice;

    SECTION("Active_When_Ready") {
        loginReady(client, 1U);
        REQUIRE(client.role(RoamIsgwRole::ACTIVE, 5U, notice));
        CHECK(notice.ready);
        CHECK(notice.role == RoamIsgwRole::ACTIVE);
        CHECK(notice.epoch == 5U);
        CHECK(client.active());
        CHECK(client.epoch() == 5U);
        CHECK(client.holds(5U));
        CHECK_FALSE(client.holds(4U));
        CHECK_FALSE(client.holds(6U));
        CHECK_FALSE(client.holds(0U));

        uint32_t epoch = 0U;
        uint8_t version = 0U;
        REQUIRE(client.fence(epoch, version));
        CHECK(epoch == 5U);
        CHECK(version == VERSION);

        // a repeated role is answered again with the same status
        REQUIRE(client.role(RoamIsgwRole::ACTIVE, 5U, notice));
        CHECK(notice.role == RoamIsgwRole::ACTIVE);
        CHECK(notice.epoch == 5U);
    }

    SECTION("Standby_Of_A_Newer_Epoch_Ends_The_Active_Role") {
        loginReady(client, 1U);
        REQUIRE(client.role(RoamIsgwRole::ACTIVE, 5U, notice));
        REQUIRE(client.role(RoamIsgwRole::STANDBY, 6U, notice));
        CHECK(notice.role == RoamIsgwRole::STANDBY);
        CHECK(notice.epoch == 6U);
        CHECK_FALSE(client.active());
        CHECK_FALSE(client.holds(5U));
    }

    SECTION("Active_Is_Declined_When_Not_Ready") {
        REQUIRE(client.sync(true, 1U, true, VERSION, notice));
        REQUIRE(client.role(RoamIsgwRole::ACTIVE, 2U, notice));
        CHECK_FALSE(notice.ready);
        CHECK(notice.role == RoamIsgwRole::STANDBY);
        CHECK(notice.epoch == 2U);
        CHECK_FALSE(client.active());
        CHECK_FALSE(client.holds(2U));

        uint32_t epoch = 0U;
        uint8_t version = 0U;
        CHECK_FALSE(client.fence(epoch, version));
        CHECK(epoch == 0U);
    }

    SECTION("Older_Epoch_Crossing_A_Newer_One_Changes_Nothing") {
        loginReady(client, 1U);
        REQUIRE(client.role(RoamIsgwRole::STANDBY, 7U, notice));
        REQUIRE(client.role(RoamIsgwRole::ACTIVE, 6U, notice));
        CHECK(notice.role == RoamIsgwRole::STANDBY);
        CHECK(notice.epoch == 7U);
        CHECK_FALSE(client.active());
    }

    SECTION("Epoch_Wrap_Past_Zero_Is_Newer") {
        loginReady(client, 1U);
        REQUIRE(client.role(RoamIsgwRole::STANDBY, 0xFFFFFFFFU, notice));
        REQUIRE(client.role(RoamIsgwRole::ACTIVE, 1U, notice));
        CHECK(notice.role == RoamIsgwRole::ACTIVE);
        CHECK(notice.epoch == 1U);
        CHECK(client.holds(1U));
    }

    SECTION("Invalid_Role_Or_Epoch_Is_Ignored") {
        loginReady(client, 1U);
        CHECK_FALSE(client.role(RoamIsgwRole::ACTIVE, 0U, notice));
        CHECK_FALSE(client.role(RoamIsgwRole::ACTIVE + 1U, 4U, notice));
        CHECK_FALSE(client.active());
        CHECK(client.epoch() == 0U);
    }
}

TEST_CASE("ISSI gateway role client demotes itself", "[fne][issi][isgw][role]")
{
    RoleClient client;
    RoleStatusNotice notice;
    loginReady(client, 1U);
    REQUIRE(client.role(RoamIsgwRole::ACTIVE, 9U, notice));
    REQUIRE(client.active());

    SECTION("Home_Link_Lost") {
        CHECK_FALSE(client.sync(false, 0U, false, 0U, notice));
        CHECK_FALSE(client.active());
        CHECK_FALSE(client.holds(9U));
        CHECK_FALSE(client.linked());
        uint32_t epoch = 0U;
        uint8_t version = 0U;
        CHECK_FALSE(client.fence(epoch, version));

        // a role cannot arrive without the link, and is not taken if it does
        CHECK_FALSE(client.role(RoamIsgwRole::ACTIVE, 9U, notice));

        // the link up again is a new login, even when its count did not move
        REQUIRE(client.sync(true, 1U, true, VERSION, notice));
        CHECK(notice.role == RoamIsgwRole::STANDBY);
        CHECK(notice.epoch == 0U);
        CHECK_FALSE(client.active());
    }

    SECTION("Home_Link_Logged_In_Again_Accepts_A_Restarted_Home's_Epochs") {
        REQUIRE(client.sync(true, 2U, true, VERSION, notice));
        CHECK(notice.role == RoamIsgwRole::STANDBY);
        CHECK(notice.epoch == 0U);
        CHECK_FALSE(client.active());

        // a home that restarted counts its epochs from 1 again
        REQUIRE(client.role(RoamIsgwRole::ACTIVE, 1U, notice));
        CHECK(client.holds(1U));
    }

    SECTION("Not_Ready") {
        REQUIRE(client.setReady(false, notice));
        CHECK_FALSE(notice.ready);
        CHECK(notice.role == RoamIsgwRole::STANDBY);
        CHECK(notice.epoch == 9U);
        CHECK_FALSE(client.active());

        // ready again, it waits for the home to give the role again
        REQUIRE(client.setReady(true, notice));
        CHECK(notice.ready);
        CHECK(notice.role == RoamIsgwRole::STANDBY);
        CHECK_FALSE(client.active());
        REQUIRE(client.role(RoamIsgwRole::ACTIVE, 10U, notice));
        CHECK(client.holds(10U));
    }
}
