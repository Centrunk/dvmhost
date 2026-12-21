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

#include "fne/network/P25IssiGatewayArbiter.h"
#include "common/network/roaming/P25Roaming.h"

#include <cstdint>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    const uint64_t GUARD_MS = 10000U;

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Makes a remote system identity.
     * @param netId WACN ID.
     * @param sysId System ID.
     * @returns RfssIdentity Remote system identity (RFSS ID 0).
     */
    RfssIdentity remote(uint32_t netId, uint32_t sysId)
    {
        RfssIdentity system;
        system.netId = netId;
        system.sysId = sysId;
        return system;
    }

    /**
     * @brief Configures an arbiter with three permitted remote systems and a 10 second guard time.
     * @param[in,out] arbiter Arbiter to configure.
     */
    void configure(P25IssiGatewayArbiter& arbiter)
    {
        arbiter.configure({ remote(0xA4C21U, 0x2F1U), remote(0xA4C21U, 0x2F2U), remote(0xA4C22U, 0x001U) }, GUARD_MS);
    }

    /**
     * @brief Finds the notice for a gateway.
     * @param notices Notices returned by clock().
     * @param peerId Gateway peer ID.
     * @returns const IssiGatewayRoleNotice* Notice, or nullptr when none was returned for the gateway.
     */
    const IssiGatewayRoleNotice* notice(const std::vector<IssiGatewayRoleNotice>& notices, uint32_t peerId)
    {
        for (const IssiGatewayRoleNotice& entry : notices) {
            if (entry.peerId == peerId)
                return &entry;
        }

        return nullptr;
    }

    /**
     * @brief Admits a gateway serving the first permitted system and reports it ready and standby.
     * @param[in,out] arbiter Arbiter.
     * @param peerId Gateway peer ID.
     * @param priority Peer list priority.
     * @param nowMs Current time in milliseconds.
     */
    void admitReady(P25IssiGatewayArbiter& arbiter, uint32_t peerId, uint8_t priority, uint64_t nowMs)
    {
        REQUIRE(arbiter.admit(peerId, priority, { remote(0xA4C21U, 0x2F1U) }, ROAM_VERSION, nowMs) == IssiGatewayAdmit::OK);
        REQUIRE(arbiter.status(peerId, true, RoamIsgwRole::STANDBY, arbiter.epoch(), nowMs));
    }

    /**
     * @brief Reports every gateway's given role back for the current epoch, as a gateway answers ROAM_ISGW_ROLE.
     * @param[in,out] arbiter Arbiter.
     * @param notices Notices returned by clock().
     * @param nowMs Current time in milliseconds.
     */
    void answer(P25IssiGatewayArbiter& arbiter, const std::vector<IssiGatewayRoleNotice>& notices, uint64_t nowMs)
    {
        for (const IssiGatewayRoleNotice& entry : notices)
            REQUIRE(arbiter.status(entry.peerId, true, entry.role, entry.epoch, nowMs));
    }
} // namespace

TEST_CASE("P25 ISSI gateway arbiter admits only flagged gateways for permitted systems", "[p25][fne][roaming][isgw]")
{
    SECTION("Unconfigured_Admits_None") {
        P25IssiGatewayArbiter arbiter;
        REQUIRE(arbiter.admit(10U, 1U, { remote(0xA4C21U, 0x2F1U) }, ROAM_VERSION, 0U) == IssiGatewayAdmit::SYSTEM_NOT_PERMITTED);
        REQUIRE_FALSE(arbiter.isGateway(10U));
    }

    SECTION("Priority_Bounds") {
        P25IssiGatewayArbiter arbiter;
        configure(arbiter);
        REQUIRE(arbiter.admit(10U, 0U, { remote(0xA4C21U, 0x2F1U) }, ROAM_VERSION, 0U) == IssiGatewayAdmit::NOT_GATEWAY);
        REQUIRE(arbiter.admit(10U, 5U, { remote(0xA4C21U, 0x2F1U) }, ROAM_VERSION, 0U) == IssiGatewayAdmit::NOT_GATEWAY);
        REQUIRE(arbiter.admit(0U, 1U, { remote(0xA4C21U, 0x2F1U) }, ROAM_VERSION, 0U) == IssiGatewayAdmit::NOT_GATEWAY);
        REQUIRE(arbiter.admit(10U, 1U, { remote(0xA4C21U, 0x2F1U) }, ROAM_VERSION, 0U) == IssiGatewayAdmit::OK);
        REQUIRE(arbiter.admit(20U, 4U, { remote(0xA4C21U, 0x2F1U) }, ROAM_VERSION, 0U) == IssiGatewayAdmit::OK);
    }

    SECTION("System_List_Bounds") {
        P25IssiGatewayArbiter arbiter;
        std::vector<RfssIdentity> permitted;
        for (uint32_t i = 0U; i < ROAM_ISGW_MAX_SYSTEMS + 1U; i++)
            permitted.push_back(remote(0xA4C21U, 0x100U + i));
        arbiter.configure(permitted, GUARD_MS);

        REQUIRE(arbiter.admit(10U, 1U, {}, ROAM_VERSION, 0U) == IssiGatewayAdmit::INVALID_SYSTEMS);
        REQUIRE(arbiter.admit(10U, 1U, permitted, ROAM_VERSION, 0U) == IssiGatewayAdmit::INVALID_SYSTEMS);

        permitted.pop_back();
        REQUIRE(arbiter.admit(10U, 1U, permitted, ROAM_VERSION, 0U) == IssiGatewayAdmit::OK);
    }

    SECTION("Every_System_Must_Be_Permitted") {
        P25IssiGatewayArbiter arbiter;
        configure(arbiter);
        REQUIRE(arbiter.admit(10U, 1U, { remote(0xA4C21U, 0x2F1U), remote(0xA4C21U, 0x2F3U) }, ROAM_VERSION, 0U) ==
            IssiGatewayAdmit::SYSTEM_NOT_PERMITTED);
        REQUIRE(arbiter.admit(10U, 1U, { remote(0xA4C23U, 0x2F1U) }, ROAM_VERSION, 0U) == IssiGatewayAdmit::SYSTEM_NOT_PERMITTED);
        REQUIRE_FALSE(arbiter.isGateway(10U));
        REQUIRE(arbiter.admit(10U, 1U, { remote(0xA4C21U, 0x2F1U), remote(0xA4C22U, 0x001U) }, ROAM_VERSION, 0U) == IssiGatewayAdmit::OK);
        REQUIRE(arbiter.isGateway(10U));
    }

    SECTION("At_Most_Four_Gateways") {
        P25IssiGatewayArbiter arbiter;
        configure(arbiter);
        for (uint32_t peerId = 10U; peerId <= 40U; peerId += 10U)
            REQUIRE(arbiter.admit(peerId, 1U, { remote(0xA4C21U, 0x2F1U) }, ROAM_VERSION, 0U) == IssiGatewayAdmit::OK);

        REQUIRE(arbiter.admit(50U, 1U, { remote(0xA4C21U, 0x2F1U) }, ROAM_VERSION, 0U) == IssiGatewayAdmit::SET_FULL);
        REQUIRE_FALSE(arbiter.isGateway(50U));

        // a gateway of the set logging in again replaces its own entry
        REQUIRE(arbiter.admit(40U, 2U, { remote(0xA4C21U, 0x2F2U) }, ROAM_VERSION, 0U) == IssiGatewayAdmit::OK);
        REQUIRE(arbiter.gateways().size() == 4U);

        REQUIRE(arbiter.remove(40U, 0U));
        REQUIRE_FALSE(arbiter.remove(40U, 0U));
        REQUIRE(arbiter.admit(50U, 1U, { remote(0xA4C21U, 0x2F1U) }, ROAM_VERSION, 0U) == IssiGatewayAdmit::OK);
    }

    SECTION("Status_From_Other_Peer_Ignored") {
        P25IssiGatewayArbiter arbiter;
        configure(arbiter);
        REQUIRE_FALSE(arbiter.status(10U, true, RoamIsgwRole::ACTIVE, 1U, 0U));
        REQUIRE(arbiter.clock(0U).empty());
    }
}

TEST_CASE("P25 ISSI gateway arbiter elects one active gateway", "[p25][fne][roaming][isgw]")
{
    SECTION("Most_Preferred_Ready_Gateway") {
        P25IssiGatewayArbiter arbiter;
        configure(arbiter);
        REQUIRE(arbiter.epoch() == 1U);

        REQUIRE(arbiter.admit(20U, 1U, { remote(0xA4C21U, 0x2F1U) }, ROAM_VERSION, 0U) == IssiGatewayAdmit::OK);
        admitReady(arbiter, 10U, 2U, 0U);

        // peer 20 is preferred but has not reported ready
        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(0U);
        REQUIRE(arbiter.epoch() == 2U);
        REQUIRE(notices.size() == 2U);
        REQUIRE(notice(notices, 10U) != nullptr);
        REQUIRE(notice(notices, 10U)->role == RoamIsgwRole::ACTIVE);
        REQUIRE(notice(notices, 10U)->epoch == 2U);
        REQUIRE(notice(notices, 20U) != nullptr);
        REQUIRE(notice(notices, 20U)->role == RoamIsgwRole::STANDBY);
        REQUIRE(notice(notices, 20U)->epoch == 2U);

        // nothing routes until the gateway reports holding the role
        REQUIRE(arbiter.activeGateway() == 0U);
        REQUIRE(arbiter.resolve(0xA4C21U, 0x2F1U) == 0U);
        REQUIRE_FALSE(arbiter.acceptsTraffic(10U, 2U));

        REQUIRE(arbiter.status(10U, true, RoamIsgwRole::ACTIVE, 2U, 10U));
        REQUIRE(arbiter.activeGateway() == 10U);
        REQUIRE(arbiter.resolve(0xA4C21U, 0x2F1U) == 10U);
        REQUIRE(arbiter.resolve(0xA4C21U, 0x2F2U) == 0U);
        REQUIRE(arbiter.acceptsTraffic(10U, 2U));
        REQUIRE_FALSE(arbiter.acceptsTraffic(10U, 1U));
        REQUIRE_FALSE(arbiter.acceptsTraffic(20U, 2U));
    }

    SECTION("Tie_Broken_By_Lower_Peer_Id") {
        P25IssiGatewayArbiter arbiter;
        configure(arbiter);
        admitReady(arbiter, 30U, 1U, 0U);
        admitReady(arbiter, 20U, 1U, 0U);
        admitReady(arbiter, 10U, 2U, 0U);

        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(0U);
        REQUIRE(notice(notices, 20U)->role == RoamIsgwRole::ACTIVE);
        REQUIRE(notice(notices, 30U)->role == RoamIsgwRole::STANDBY);
        REQUIRE(notice(notices, 10U)->role == RoamIsgwRole::STANDBY);
    }

    SECTION("Role_Encoded_At_Gateway_Version") {
        P25IssiGatewayArbiter arbiter;
        configure(arbiter);
        REQUIRE(arbiter.admit(10U, 1U, { remote(0xA4C21U, 0x2F1U) }, ROAM_MIN_VERSION, 0U) == IssiGatewayAdmit::OK);

        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(0U);
        REQUIRE(notices.size() == 1U);
        REQUIRE(notices[0U].version == ROAM_MIN_VERSION);
        REQUIRE(arbiter.gateways()[0U].version == ROAM_MIN_VERSION);
    }

    SECTION("No_Ready_Gateway_No_Election") {
        P25IssiGatewayArbiter arbiter;
        configure(arbiter);
        REQUIRE(arbiter.admit(10U, 1U, { remote(0xA4C21U, 0x2F1U) }, ROAM_VERSION, 0U) == IssiGatewayAdmit::OK);

        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(0U);
        REQUIRE(arbiter.epoch() == 1U);
        REQUIRE(notices.size() == 1U);
        REQUIRE(notices[0U].role == RoamIsgwRole::STANDBY);
        REQUIRE(notices[0U].epoch == 1U);
    }

    SECTION("Non_Preemptive") {
        P25IssiGatewayArbiter arbiter;
        configure(arbiter);
        admitReady(arbiter, 10U, 2U, 0U);
        answer(arbiter, arbiter.clock(0U), 0U);
        REQUIRE(arbiter.activeGateway() == 10U);
        const uint32_t epoch = arbiter.epoch();

        // a more preferred gateway that comes up later stays standby
        admitReady(arbiter, 20U, 1U, 100U);
        answer(arbiter, arbiter.clock(100U), 100U);
        REQUIRE(arbiter.clock(5000U).empty());
        REQUIRE(arbiter.activeGateway() == 10U);
        REQUIRE(arbiter.epoch() == epoch);
    }

    SECTION("Role_Repeated_Until_Reported") {
        P25IssiGatewayArbiter arbiter;
        configure(arbiter);
        admitReady(arbiter, 10U, 1U, 0U);

        REQUIRE(arbiter.clock(0U).size() == 1U);
        REQUIRE(arbiter.clock(ROAM_ISSI_GATEWAY_ROLE_RETRY_MS - 1U).empty());

        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(ROAM_ISSI_GATEWAY_ROLE_RETRY_MS);
        REQUIRE(notices.size() == 1U);
        REQUIRE(notices[0U].role == RoamIsgwRole::ACTIVE);

        // a status of an older epoch crossed the role message; the role is still repeated
        REQUIRE(arbiter.status(10U, true, RoamIsgwRole::STANDBY, 1U, ROAM_ISSI_GATEWAY_ROLE_RETRY_MS));
        REQUIRE(arbiter.activeGateway() == 0U);
        REQUIRE(arbiter.clock(2U * ROAM_ISSI_GATEWAY_ROLE_RETRY_MS).size() == 1U);

        answer(arbiter, notices, 2U * ROAM_ISSI_GATEWAY_ROLE_RETRY_MS);
        REQUIRE(arbiter.clock(10U * ROAM_ISSI_GATEWAY_ROLE_RETRY_MS).empty());
        REQUIRE(arbiter.activeGateway() == 10U);
    }
}

TEST_CASE("P25 ISSI gateway arbiter fails over without two gateways serving", "[p25][fne][roaming][isgw]")
{
    // gateways 10 (priority 1, active) and 20 (priority 2, standby)
    P25IssiGatewayArbiter arbiter;
    configure(arbiter);
    admitReady(arbiter, 10U, 1U, 0U);
    admitReady(arbiter, 20U, 2U, 0U);
    answer(arbiter, arbiter.clock(0U), 0U);
    REQUIRE(arbiter.activeGateway() == 10U);
    REQUIRE(arbiter.epoch() == 2U);

    SECTION("Removal_Waits_For_Guard_Time") {
        REQUIRE(arbiter.remove(10U, 1000U));
        REQUIRE(arbiter.epoch() == 3U);
        REQUIRE(arbiter.activeGateway() == 0U);
        REQUIRE_FALSE(arbiter.acceptsTraffic(10U, 2U));

        // the standby reporting the new epoch does not end the wait: the gateway that left cannot report
        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(1000U);
        REQUIRE(notices.size() == 1U);
        REQUIRE(notices[0U].role == RoamIsgwRole::STANDBY);
        answer(arbiter, notices, 1000U);
        REQUIRE(arbiter.clock(1000U + GUARD_MS - 1U).empty());
        REQUIRE(arbiter.epoch() == 3U);

        notices = arbiter.clock(1000U + GUARD_MS);
        REQUIRE(arbiter.epoch() == 4U);
        REQUIRE(notices.size() == 1U);
        REQUIRE(notices[0U].peerId == 20U);
        REQUIRE(notices[0U].role == RoamIsgwRole::ACTIVE);
        REQUIRE(notices[0U].epoch == 4U);
    }

    SECTION("Removed_Gateway_Returns_As_Standby") {
        REQUIRE(arbiter.remove(10U, 1000U));
        answer(arbiter, arbiter.clock(1000U + GUARD_MS), 1000U + GUARD_MS);
        REQUIRE(arbiter.activeGateway() == 20U);

        // it reports standby for the current epoch at login, so no role is due and 20 keeps the role
        admitReady(arbiter, 10U, 1U, 20000U);
        REQUIRE(arbiter.clock(20000U).empty());
        REQUIRE(arbiter.activeGateway() == 20U);
    }

    SECTION("New_Login_Of_Active_Gateway_Is_A_Link_Loss") {
        REQUIRE(arbiter.admit(10U, 1U, { remote(0xA4C21U, 0x2F1U) }, ROAM_VERSION, 1000U) == IssiGatewayAdmit::OK);
        REQUIRE(arbiter.activeGateway() == 0U);
        REQUIRE(arbiter.epoch() == 3U);

        answer(arbiter, arbiter.clock(1000U), 1000U);
        REQUIRE(arbiter.clock(1000U + GUARD_MS - 1U).empty());

        // both report ready standby; the guard runs out and the most preferred is elected again
        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(1000U + GUARD_MS);
        REQUIRE(notice(notices, 10U)->role == RoamIsgwRole::ACTIVE);
        REQUIRE(notice(notices, 20U)->role == RoamIsgwRole::STANDBY);
    }

    SECTION("Refused_Login_Of_Active_Gateway_Removes_It") {
        REQUIRE(arbiter.admit(10U, 0U, { remote(0xA4C21U, 0x2F1U) }, ROAM_VERSION, 1000U) == IssiGatewayAdmit::NOT_GATEWAY);
        REQUIRE_FALSE(arbiter.isGateway(10U));
        REQUIRE(arbiter.activeGateway() == 0U);
        REQUIRE(arbiter.epoch() == 3U);
    }

    SECTION("Active_Not_Ready_Ends_On_Standby_Report") {
        REQUIRE(arbiter.status(10U, false, RoamIsgwRole::ACTIVE, 2U, 1000U));
        REQUIRE(arbiter.activeGateway() == 0U);
        REQUIRE(arbiter.epoch() == 3U);

        // gateway 10 still claims the role, so 20 waits
        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(1000U);
        REQUIRE(notices.size() == 2U);
        REQUIRE(arbiter.status(20U, true, RoamIsgwRole::STANDBY, 3U, 1000U));
        REQUIRE(arbiter.clock(2000U).size() == 1U);
        REQUIRE(arbiter.epoch() == 3U);

        // once it reports standby for epoch 3, 20 is elected without waiting out the guard time
        REQUIRE(arbiter.status(10U, false, RoamIsgwRole::STANDBY, 3U, 2500U));
        notices = arbiter.clock(2500U);
        REQUIRE(arbiter.epoch() == 4U);
        REQUIRE(notice(notices, 20U)->role == RoamIsgwRole::ACTIVE);
    }

    SECTION("Active_Not_Ready_Ends_On_Guard_Time") {
        REQUIRE(arbiter.status(10U, false, RoamIsgwRole::ACTIVE, 2U, 1000U));
        REQUIRE(arbiter.clock(1000U + GUARD_MS - 1U).size() == 2U);
        REQUIRE(arbiter.epoch() == 3U);

        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(1000U + GUARD_MS);
        REQUIRE(arbiter.epoch() == 4U);
        REQUIRE(notice(notices, 20U)->role == RoamIsgwRole::ACTIVE);
        REQUIRE(notice(notices, 10U)->role == RoamIsgwRole::STANDBY);
    }

    SECTION("Declined_Role_Needs_No_Guard") {
        REQUIRE(arbiter.remove(10U, 1000U));
        REQUIRE(arbiter.remove(20U, 1000U));
        admitReady(arbiter, 30U, 1U, 20000U);
        admitReady(arbiter, 40U, 2U, 20000U);
        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(20000U);
        REQUIRE(notice(notices, 30U)->role == RoamIsgwRole::ACTIVE);
        const uint32_t epoch = notices[0U].epoch;

        // 30 holds standby for the epoch that gave it the role: it is not serving
        REQUIRE(arbiter.status(30U, true, RoamIsgwRole::STANDBY, epoch, 20100U));
        REQUIRE(arbiter.status(40U, true, RoamIsgwRole::STANDBY, epoch + 1U, 20100U));
        notices = arbiter.clock(20100U);
        REQUIRE(arbiter.epoch() == epoch + 2U);
        REQUIRE(notice(notices, 40U)->role == RoamIsgwRole::ACTIVE);
        REQUIRE(notice(notices, 30U)->role == RoamIsgwRole::STANDBY);
    }

    SECTION("Unexpected_Active_Claim_Delays_Election") {
        admitReady(arbiter, 30U, 3U, 1000U);
        REQUIRE(arbiter.status(30U, true, RoamIsgwRole::ACTIVE, 2U, 1000U));
        REQUIRE(arbiter.activeGateway() == 10U);

        // the active gateway leaves; 30 still claims the role, so even after 10's guard time nobody is elected
        REQUIRE(arbiter.remove(10U, 2000U));
        answer(arbiter, { IssiGatewayRoleNotice { 20U, RoamIsgwRole::STANDBY, 3U } }, 2000U);
        REQUIRE(arbiter.status(30U, true, RoamIsgwRole::ACTIVE, 2U, 2000U + GUARD_MS - 1U));
        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(2000U + GUARD_MS);
        REQUIRE(notice(notices, 20U) == nullptr);
        REQUIRE(arbiter.epoch() == 3U);

        // once 30 reports standby, 20 is elected
        REQUIRE(arbiter.status(30U, true, RoamIsgwRole::STANDBY, 3U, 2000U + GUARD_MS));
        notices = arbiter.clock(2000U + GUARD_MS);
        REQUIRE(notice(notices, 20U)->role == RoamIsgwRole::ACTIVE);
    }

    SECTION("Removed_Claimant_Holds_Until_Guard_Time") {
        REQUIRE(arbiter.status(10U, false, RoamIsgwRole::ACTIVE, 2U, 1000U));
        REQUIRE(arbiter.remove(10U, 1500U));
        answer(arbiter, arbiter.clock(1500U), 1500U);
        REQUIRE(arbiter.clock(1500U + GUARD_MS - 1U).empty());

        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(1500U + GUARD_MS);
        REQUIRE(notice(notices, 20U)->role == RoamIsgwRole::ACTIVE);
    }
}

TEST_CASE("P25 ISSI gateway arbiter switches on an operator's request", "[p25][fne][roaming][isgw]")
{
    // gateways 10 (priority 1, active), 20 (priority 3) and 30 (priority 2)
    P25IssiGatewayArbiter arbiter;
    configure(arbiter);
    admitReady(arbiter, 10U, 1U, 0U);
    admitReady(arbiter, 20U, 3U, 0U);
    admitReady(arbiter, 30U, 2U, 0U);
    answer(arbiter, arbiter.clock(0U), 0U);
    REQUIRE(arbiter.activeGateway() == 10U);

    SECTION("Refused_Targets") {
        REQUIRE_FALSE(arbiter.forceSwitch(10U, 100U));
        REQUIRE_FALSE(arbiter.forceSwitch(99U, 100U));
        REQUIRE(arbiter.status(20U, false, RoamIsgwRole::STANDBY, 2U, 100U));
        REQUIRE_FALSE(arbiter.forceSwitch(20U, 100U));
        REQUIRE(arbiter.activeGateway() == 10U);
        REQUIRE(arbiter.epoch() == 2U);
    }

    SECTION("Named_Target_Wins_Over_Priority") {
        REQUIRE(arbiter.forceSwitch(20U, 100U));
        REQUIRE(arbiter.activeGateway() == 0U);
        REQUIRE(arbiter.epoch() == 3U);

        // nobody is elected until the old active reports standby
        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(100U);
        REQUIRE(notices.size() == 3U);
        REQUIRE(arbiter.status(20U, true, RoamIsgwRole::STANDBY, 3U, 100U));
        REQUIRE(arbiter.status(30U, true, RoamIsgwRole::STANDBY, 3U, 100U));
        REQUIRE(arbiter.clock(200U).empty());
        REQUIRE(arbiter.epoch() == 3U);

        REQUIRE(arbiter.status(10U, true, RoamIsgwRole::STANDBY, 3U, 300U));
        notices = arbiter.clock(300U);
        REQUIRE(arbiter.epoch() == 4U);
        REQUIRE(notice(notices, 20U)->role == RoamIsgwRole::ACTIVE);
        answer(arbiter, notices, 300U);
        REQUIRE(arbiter.activeGateway() == 20U);
    }

    SECTION("No_Target_Takes_Next_Most_Preferred") {
        REQUIRE(arbiter.forceSwitch(0U, 100U));
        REQUIRE(arbiter.status(10U, true, RoamIsgwRole::STANDBY, 3U, 100U));
        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(100U);
        REQUIRE(notice(notices, 30U)->role == RoamIsgwRole::ACTIVE);
    }

    SECTION("Target_That_Left_Falls_Back_To_Election") {
        REQUIRE(arbiter.forceSwitch(20U, 100U));
        REQUIRE(arbiter.status(10U, true, RoamIsgwRole::STANDBY, 3U, 100U));
        REQUIRE(arbiter.remove(20U, 100U));
        std::vector<IssiGatewayRoleNotice> notices = arbiter.clock(100U);
        REQUIRE(notice(notices, 10U)->role == RoamIsgwRole::ACTIVE);
    }

    SECTION("No_Other_Ready_Gateway") {
        REQUIRE(arbiter.status(20U, false, RoamIsgwRole::STANDBY, 2U, 100U));
        REQUIRE(arbiter.status(30U, false, RoamIsgwRole::STANDBY, 2U, 100U));
        REQUIRE_FALSE(arbiter.forceSwitch(0U, 100U));
        REQUIRE(arbiter.activeGateway() == 10U);
    }

    SECTION("Snapshot") {
        std::vector<IssiGatewayState> gateways = arbiter.gateways();
        REQUIRE(gateways.size() == 3U);
        REQUIRE(gateways[0U].peerId == 10U);
        REQUIRE(gateways[0U].role == RoamIsgwRole::ACTIVE);
        REQUIRE(gateways[0U].reportedEpoch == 2U);
        REQUIRE(gateways[0U].systems.size() == 1U);
        REQUIRE(gateways[0U].systems[0U].netId == 0xA4C21U);
        REQUIRE(gateways[1U].peerId == 20U);
        REQUIRE(gateways[1U].role == RoamIsgwRole::STANDBY);
        REQUIRE(gateways[2U].priority == 2U);
    }
}
