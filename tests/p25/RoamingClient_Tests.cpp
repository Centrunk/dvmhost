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
#include "common/network/roaming/P25Roaming.h"
#include "common/network/RTPFNEHeader.h"
#include "host/p25/RoamingClient.h"

#include <catch2/catch_test_macros.hpp>

#include <functional>
#include <utility>
#include <vector>

using namespace network;
using namespace network::roaming;
using namespace p25;

namespace {
    /**
     * @brief One message the client asked to send.
     */
    struct ClientSend {
        uint8_t subFunc = 0U;                   //!< ROAMING sub-function.
        std::vector<uint8_t> data;              //!< Encoded message.
    };

    /**
     * @brief One outcome callback invocation.
     */
    struct OutcomeCall {
        SUID suid;                              //!< Roaming SUID.
        RoamingClient::Outcome outcome = RoamingClient::Outcome::FAILED;  //!< Outcome.
        RoamingClient::Profile profile;      //!< Service profile.
        bool onAir = false;                     //!< SU waiting for an on-air answer.
    };

    const SUID ROAMER = { 0xBB800U, 0x002U, 1001U };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief RoamingClient with recording callbacks; the site is $BB800.$001 RFSS 1.
     */
    class ClientRig {
    public:
        /**
         * @brief Initializes a new instance of the ClientRig class.
         */
        ClientRig() :
            client(5000U),
            capable(true),
            admit(true),
            regCmdFound(true),
            homeDeregFound(true),
            version(ROAM_VERSION),
            versionCalls(0U),
            sends(),
            outcomes(),
            homeDeregs(),
            regCmds(),
            forcedExpired(),
            presenceAired(true),
            presenceChecks(),
            inOutcome(nullptr)
        {
            client.setContextProvider([this](RfssIdentity& serving) {
                serving = RfssIdentity{ 0xBB800U, 0x001U, 0x01U };
                return capable;
            });
            client.setSender([this](uint8_t subFunc, const uint8_t* data, uint32_t length) {
                ClientSend send;
                send.subFunc = subFunc;
                send.data.assign(data, data + length);
                sends.push_back(send);
                return true;
            });
            client.setVersionProvider([this]() {
                ++versionCalls;
                return version;
            });
            client.setOutcomeCallback([this](const SUID& suid, RoamingClient::Outcome outcome, const RoamingClient::Profile& profile, bool onAir) {
                OutcomeCall call;
                call.suid = suid;
                call.outcome = outcome;
                call.profile = profile;
                call.onAir = onAir;
                outcomes.push_back(call);
                if (inOutcome != nullptr) {
                    inOutcome(suid);
                }
                return admit;
            });
            client.setHomeDeregCallback([this](const SUID& suid, uint8_t qualifier) {
                homeDeregs.push_back(std::make_pair(suid, qualifier));
                return homeDeregFound;
            });
            client.setRegCmdCallback([this](const SUID& suid) {
                regCmds.push_back(suid);
                return regCmdFound;
            });
            client.setForcedExpiryCallback([this](const SUID& suid) { forcedExpired.push_back(suid); });
            client.setPresenceCheckCallback([this](const SUID& suid) {
                presenceChecks.push_back(suid);
                return presenceAired;
            });
        }
        ClientRig(const ClientRig&) = delete;
        ClientRig& operator=(const ClientRig&) = delete;

        /**
         * @brief Counts sends of a sub-function.
         * @param subFunc ROAMING sub-function.
         * @returns size_t Count.
         */
        size_t count(uint8_t subFunc) const
        {
            size_t total = 0U;
            for (const ClientSend& send : sends) {
                if (send.subFunc == subFunc) {
                    ++total;
                }
            }
            return total;
        }

        /**
         * @brief Decodes the last send of a sub-function (REQUIREs one exists).
         * @param subFunc ROAMING sub-function.
         * @returns RoamingMessage Decoded message.
         */
        RoamingMessage last(uint8_t subFunc) const
        {
            for (auto it = sends.rbegin(); it != sends.rend(); ++it) {
                if (it->subFunc == subFunc) {
                    RoamingMessage msg;
                    REQUIRE(P25Roaming::decode(subFunc, it->data.data(), (uint32_t)it->data.size(), msg) == RoamDecode::OK);
                    return msg;
                }
            }
            FAIL("no matching send");
            return RoamingMessage();
        }

        /**
         * @brief Encodes and delivers a message to the client.
         * @param msg Message.
         */
        void deliver(const RoamingMessage& msg)
        {
            uint8_t buffer[MSG_ROAM_MAX_LEN];
            const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
            REQUIRE(length > 0U);
            client.processMessage(msg.subFunc, buffer, length);
        }

        /**
         * @brief Answers the last Serving Registration.
         * @param result Result code.
         * @param access Access value.
         * @param flags Flags.
         */
        void respond(uint8_t result, uint8_t access = RoamAccess::FULL, uint8_t flags = 0x00U)
        {
            const RoamingMessage reg = last(NET_SUBFUNC::ROAM_SERVING_REG);
            RoamingMessage rsp;
            rsp.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
            rsp.txnId = reg.txnId;
            rsp.suid = reg.suid;
            rsp.result = result;
            rsp.expires = ROAM_DEFAULT_EXPIRES;
            rsp.access = access;
            rsp.flags = flags;
            deliver(rsp);
        }

        /**
         * @brief Delivers a home-side request.
         * @param subFunc ROAM_HOME_DEREG or ROAM_QUERY.
         * @param suid Subject SUID.
         * @param txnId Transaction ID.
         * @param value Qualifier or query type.
         */
        void request(uint8_t subFunc, const SUID& suid, uint32_t txnId, uint8_t value)
        {
            RoamingMessage msg;
            msg.subFunc = subFunc;
            msg.txnId = txnId;
            msg.suid = suid;
            msg.qualifier = value;
            msg.queryType = value;
            deliver(msg);
        }

        /**
         * @brief Registers ROAMER through a successful home answer.
         */
        void registerRoamer()
        {
            REQUIRE(client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
            respond(RoamResult::SUCCESS);
            REQUIRE(client.isRoamer(ROAMER));
        }

        RoamingClient client;
        bool capable;
        bool admit;
        bool regCmdFound;
        bool homeDeregFound;
        uint8_t version;                        //!< ROAMING protocol version the provider reports.
        uint32_t versionCalls;                  //!< Number of times the client asked for the version.
        std::vector<ClientSend> sends;
        std::vector<OutcomeCall> outcomes;
        std::vector<std::pair<SUID, uint8_t>> homeDeregs;
        std::vector<SUID> regCmds;
        std::vector<SUID> forcedExpired;
        bool presenceAired;                     //!< Flag indicating the presence check callback airs a Radio Check.
        std::vector<SUID> presenceChecks;       //!< Radio Checks the presence check callback was asked to air.
        /** @brief Runs inside the outcome callback, while the client's mutex is released (nullptr = nothing). */
        std::function<void(const SUID&)> inOutcome;
    };
} // namespace

TEST_CASE("P25 roaming client Serving Registration outcomes", "[p25][roaming][client]")
{
    ClientRig rig;

    SECTION("Request_Sends_One_Confirmed_Serving_Registration") {
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        const RoamingMessage reg = rig.last(NET_SUBFUNC::ROAM_SERVING_REG);
        CHECK(reg.hopCount == ROAM_DEFAULT_HOP_COUNT);
        CHECK(reg.suid == ROAMER);
        CHECK(reg.serving == RfssIdentity{ 0xBB800U, 0x001U, 0x01U });
        CHECK(reg.presence == RoamPresence::CONFIRMED);
        CHECK(rig.client.isPending(ROAMER));

        CHECK(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::PENDING);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
    }

    SECTION("Link_Without_Roaming") {
        rig.capable = false;
        CHECK(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::NOT_CAPABLE);
        CHECK(rig.sends.empty());
    }

    SECTION("Unencodable_SUID_Creates_No_Pending_Entry") {
        const SUID bad = { ROAM_MAX_WACN + 1U, 0x002U, 1001U };
        CHECK(rig.client.requestRegistration(bad, true) == RoamingClient::RequestResult::NOT_CAPABLE);
        CHECK(rig.sends.empty());
        CHECK_FALSE(rig.client.isPending(bad));
    }

    SECTION("Success_Registers_The_Roamer") {
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        rig.respond(RoamResult::SUCCESS);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::SUCCESS);
        CHECK(rig.outcomes[0U].onAir);
        CHECK(rig.outcomes[0U].profile.access == RoamAccess::FULL);
        CHECK(rig.outcomes[0U].profile.expires == ROAM_DEFAULT_EXPIRES);
        CHECK_FALSE(rig.outcomes[0U].profile.inhibited);
        CHECK(rig.client.isRoamer(ROAMER));
        CHECK_FALSE(rig.client.isPending(ROAMER));
        CHECK(rig.client.roamers().size() == 1U);
    }

    SECTION("Emergency_Access_And_Radio_Inhibit_Profile") {
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        rig.respond(RoamResult::SUCCESS, RoamAccess::EMERGENCY_ONLY, ROAM_FLAG_RADIO_INHIBITED);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].profile.access == RoamAccess::EMERGENCY_ONLY);
        CHECK(rig.outcomes[0U].profile.inhibited);
        RoamingClient::Profile held;
        REQUIRE(rig.client.roamerProfile(ROAMER, held));
        CHECK(held.access == RoamAccess::EMERGENCY_ONLY);
    }

    SECTION("Known_Failure_Codes_Are_Rejected") {
        const uint8_t codes[5U] = { RoamResult::MME_SU_REG_DISALLOWED, RoamResult::MME_MUST_CONFIRM_SU_PRESENCE,
            RoamResult::GEN_PROC_UNSUPPORTED, RoamResult::MME_SU_UNKNOWN, RoamResult::MME_SU_AUTHEN_REQUIRED };
        uint32_t unitId = 2000U;
        for (uint8_t code : codes) {
            INFO("result " << (uint32_t)code);
            const SUID suid = { 0xBB800U, 0x002U, unitId++ };
            REQUIRE(rig.client.requestRegistration(suid, true) == RoamingClient::RequestResult::SENT);
            rig.respond(code);
            REQUIRE_FALSE(rig.outcomes.empty());
            CHECK(rig.outcomes.back().outcome == RoamingClient::Outcome::REJECTED);
            CHECK(rig.outcomes.back().profile.result == code);
            CHECK_FALSE(rig.client.isRoamer(suid));
            // a rejection is not FAILED, so no RetryTime hold-off
            CHECK(rig.client.requestRegistration(suid, true) == RoamingClient::RequestResult::SENT);
        }
    }

    SECTION("Unknown_Result_Code_Is_FAILED") {
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        rig.respond(0x99U);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::FAILED);
        CHECK(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::HELD_OFF);
    }

    SECTION("Retry_Later_Leaves_The_SU_To_Retry_With_No_Hold_Off") {
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        rig.respond(RoamResult::DVM_RETRY_LATER, RoamAccess::NONE);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::RETRY_LATER);
        CHECK(rig.outcomes[0U].onAir);
        CHECK(rig.outcomes[0U].profile.result == RoamResult::DVM_RETRY_LATER);
        CHECK_FALSE(rig.client.isPending(ROAMER));
        CHECK_FALSE(rig.client.isRoamer(ROAMER));

        // the SU's own retry is a new transaction toward the FNE, not held off by RetryTime
        CHECK(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
        rig.respond(RoamResult::SUCCESS);
        REQUIRE(rig.outcomes.size() == 2U);
        CHECK(rig.outcomes[1U].outcome == RoamingClient::Outcome::SUCCESS);
        CHECK(rig.client.isRoamer(ROAMER));
    }

    SECTION("Retry_Later_For_A_Refresh_Is_FAILED") {
        rig.registerRoamer();
        rig.outcomes.clear();
        REQUIRE(rig.client.requestRegistration(ROAMER, false) == RoamingClient::RequestResult::SENT);
        rig.respond(RoamResult::DVM_RETRY_LATER, RoamAccess::NONE);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::FAILED);
        CHECK_FALSE(rig.outcomes[0U].onAir);
        CHECK(rig.client.isRoamer(ROAMER));
    }

    SECTION("A_Build_Without_Retry_Later_Reads_It_As_An_Unknown_Result") {
        // A host of the previous revision has no DVM_RETRY_LATER case, so it reads $E0 like any other undefined code:
        //  FAILED, RetryTime held off, and its SU answered REG_DENY (home unreachable). Shown here with $E1, which this
        //  build does not define either.
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        rig.respond((uint8_t)(RoamResult::DVM_RETRY_LATER + 1U), RoamAccess::NONE);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::FAILED);
        CHECK(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::HELD_OFF);
    }

    SECTION("General_Response_Rejecting_The_Request") {
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        RoamingMessage gen;
        gen.subFunc = NET_SUBFUNC::ROAM_GEN_RSP;
        gen.txnId = rig.last(NET_SUBFUNC::ROAM_SERVING_REG).txnId;
        gen.rejectedSubFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        gen.result = RoamResult::GEN_PROC_UNSUPPORTED;
        rig.deliver(gen);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::REJECTED);
        CHECK(rig.outcomes[0U].profile.result == RoamResult::GEN_PROC_UNSUPPORTED);
    }

    SECTION("Success_Not_Admitted_Sends_Serving_Deregistration") {
        rig.admit = false;
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        rig.respond(RoamResult::SUCCESS, RoamAccess::NONE);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
        CHECK(rig.last(NET_SUBFUNC::ROAM_SERVING_DEREG).serving == RfssIdentity{ 0xBB800U, 0x001U, 0x01U });
        CHECK_FALSE(rig.client.isRoamer(ROAMER));
    }
}

TEST_CASE("P25 roaming client timeout, hold-off and late responses", "[p25][roaming][client]")
{
    ClientRig rig;

    SECTION("Timeout_Is_FAILED_And_Held_Off_For_RetryTime") {
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        rig.client.clock(4999U);
        CHECK(rig.outcomes.empty());
        rig.client.clock(1U);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::FAILED);
        CHECK(rig.outcomes[0U].onAir);

        CHECK(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::HELD_OFF);
        rig.client.clock(9999U);
        CHECK(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::HELD_OFF);
        rig.client.clock(1U);
        CHECK(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        // the first request, its one retransmission inside the single 4999 ms clock step, and the new request
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 3U);

        // a configured roamingHomeTimeout replaces the default for the next request
        rig.client.clock(5000U);
        rig.client.clock(10000U);
        rig.client.setHomeTimeout(2000U);
        CHECK(rig.client.homeTimeout() == 2000U);
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        REQUIRE(rig.outcomes.size() == 2U);
        rig.client.clock(1999U);
        CHECK(rig.outcomes.size() == 2U);
        rig.client.clock(1U);
        CHECK(rig.outcomes.size() == 3U);
    }

    SECTION("Late_Success_After_Denial_Sends_Serving_Deregistration") {
        rig.admit = false;
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        rig.client.clock(5000U);
        REQUIRE(rig.outcomes.size() == 1U);
        rig.respond(RoamResult::SUCCESS);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
        CHECK(rig.outcomes.size() == 1U);

        // a duplicate late success does not send a second Serving Deregistration
        rig.respond(RoamResult::SUCCESS);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
    }

    SECTION("Deregistration_While_The_First_Registration_Is_Pending_Deregisters_A_Late_Success") {
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        CHECK_FALSE(rig.client.servingDeregistration(ROAMER));
        CHECK_FALSE(rig.client.isPending(ROAMER));
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);

        // the home's success arrives after the SU left: exactly one Serving Deregistration so the home does not
        //  record the SU as served here for expires
        rig.respond(RoamResult::SUCCESS);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
        CHECK(rig.last(NET_SUBFUNC::ROAM_SERVING_DEREG).suid == ROAMER);
        CHECK(rig.outcomes.empty());
        CHECK_FALSE(rig.client.isRoamer(ROAMER));

        rig.respond(RoamResult::SUCCESS);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
    }

    SECTION("Deregistration_While_Pending_Does_Not_Hold_Off_A_New_Registration") {
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        const RoamingMessage first = rig.last(NET_SUBFUNC::ROAM_SERVING_REG);
        CHECK_FALSE(rig.client.servingDeregistration(ROAMER));

        // the SU registers again at once; the abandoned transaction's success is then stale
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        RoamingMessage stale;
        stale.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        stale.txnId = first.txnId;
        stale.suid = ROAMER;
        stale.result = RoamResult::SUCCESS;
        stale.expires = ROAM_DEFAULT_EXPIRES;
        stale.access = RoamAccess::FULL;
        rig.deliver(stale);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);

        rig.respond(RoamResult::SUCCESS);
        CHECK(rig.client.isRoamer(ROAMER));
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
    }

    SECTION("Late_Success_After_Local_Admission_Is_Dropped") {
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        rig.client.clock(5000U);
        rig.respond(RoamResult::SUCCESS);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
        CHECK(rig.outcomes.size() == 1U);
        CHECK_FALSE(rig.client.isRoamer(ROAMER));
    }
}

TEST_CASE("P25 roaming client refresh and link resynchronisation", "[p25][roaming][client]")
{
    ClientRig rig;
    rig.registerRoamer();
    rig.sends.clear();
    rig.outcomes.clear();

    SECTION("Timer_Refresh_At_80_Percent_Is_Not_Confirmed") {
        // 80 % of 18000 s = 14400 s
        rig.client.clock(14399999U);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 0U);
        rig.client.clock(1U);
        REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        CHECK(rig.last(NET_SUBFUNC::ROAM_SERVING_REG).presence == RoamPresence::NOT_CONFIRMED);

        rig.respond(RoamResult::SUCCESS);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::SUCCESS);
        CHECK_FALSE(rig.outcomes[0U].onAir);
        CHECK(rig.client.isRoamer(ROAMER));
    }

    SECTION("Failed_Timer_Refresh_Keeps_The_Roamer_And_Retries_After_RetryTime") {
        rig.client.clock(14400000U);
        REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        rig.client.clock(5000U);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::FAILED);
        CHECK_FALSE(rig.outcomes[0U].onAir);
        CHECK(rig.client.isRoamer(ROAMER));

        rig.client.clock(9999U);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        rig.client.clock(1U);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
    }

    SECTION("Late_Success_For_Failed_Refresh_Of_Held_Roamer_Is_Dropped") {
        // the host does not admit on FAILED, but the roamer is still held, so a late success must not deregister it
        rig.admit = false;
        rig.client.clock(14400000U);
        REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        rig.client.clock(5000U);
        REQUIRE(rig.outcomes.size() == 1U);
        rig.respond(RoamResult::SUCCESS);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
        CHECK(rig.outcomes.size() == 1U);
        CHECK(rig.client.isRoamer(ROAMER));
    }

    SECTION("Link_Loss_Fails_Pending_And_Restore_Resynchronises") {
        const SUID other = { 0xBB800U, 0x002U, 1002U };
        REQUIRE(rig.client.requestRegistration(other, true) == RoamingClient::RequestResult::SENT);
        rig.capable = false;
        rig.client.clock(1U);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].suid == other);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::FAILED);
        CHECK(rig.client.isRoamer(ROAMER));

        rig.sends.clear();
        rig.capable = true;
        rig.client.clock(1U);
        REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        const RoamingMessage resync = rig.last(NET_SUBFUNC::ROAM_SERVING_REG);
        CHECK(resync.suid == ROAMER);
        CHECK(resync.presence == RoamPresence::NOT_CONFIRMED);
    }

    SECTION("SU_Request_Between_Restore_And_Clock_Does_Not_Skip_Resynchronisation") {
        rig.capable = false;
        rig.client.clock(1U);
        rig.capable = true;
        const SUID other = { 0xBB800U, 0x002U, 1003U };
        REQUIRE(rig.client.requestRegistration(other, true) == RoamingClient::RequestResult::SENT);

        rig.sends.clear();
        rig.client.clock(1U);
        REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        const RoamingMessage resync = rig.last(NET_SUBFUNC::ROAM_SERVING_REG);
        CHECK(resync.suid == ROAMER);
        CHECK(resync.presence == RoamPresence::NOT_CONFIRMED);
    }

    SECTION("Pending_Fails_On_Any_Clock_Without_A_Roaming_Link") {
        rig.capable = false;
        rig.client.clock(1U);
        rig.capable = true;
        const SUID other = { 0xBB800U, 0x002U, 1004U };
        REQUIRE(rig.client.requestRegistration(other, true) == RoamingClient::RequestResult::SENT);

        rig.capable = false;
        rig.client.clock(1U);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].suid == other);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::FAILED);
        CHECK_FALSE(rig.client.isPending(other));
    }
}

TEST_CASE("P25 roaming client supersedes a pending Not Confirmed registration when the SU registers on air", "[p25][roaming][client][supersede]")
{
    ClientRig rig;
    rig.registerRoamer();
    rig.sends.clear();
    rig.outcomes.clear();

    // answers one transaction of the roamer
    auto answer = [&rig](uint32_t txnId, uint8_t result) {
        RoamingMessage rsp;
        rsp.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        rsp.txnId = txnId;
        rsp.suid = ROAMER;
        rsp.result = result;
        rsp.expires = ROAM_DEFAULT_EXPIRES;
        rsp.access = RoamAccess::FULL;
        rig.deliver(rsp);
    };

    // the SU registers on air while a Not Confirmed request is pending: one Confirmed request in a new transaction
    auto supersede = [&rig](uint32_t& oldTxnId, uint32_t& newTxnId) {
        REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        const RoamingMessage old = rig.last(NET_SUBFUNC::ROAM_SERVING_REG);
        REQUIRE(old.presence == RoamPresence::NOT_CONFIRMED);
        oldTxnId = old.txnId;

        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
        const RoamingMessage confirmed = rig.last(NET_SUBFUNC::ROAM_SERVING_REG);
        CHECK(confirmed.presence == RoamPresence::CONFIRMED);
        CHECK(confirmed.suid == ROAMER);
        CHECK(confirmed.txnId != oldTxnId);
        newTxnId = confirmed.txnId;
        CHECK(rig.client.isPending(ROAMER));
        CHECK(rig.outcomes.empty());

        // a repeat of the SU's request while the Confirmed one is pending sends nothing more
        CHECK(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::PENDING);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
    };

    uint32_t oldTxnId = 0U;
    uint32_t newTxnId = 0U;

    SECTION("Refresh_Home_Holds_The_SU_Elsewhere_The_SU_Is_Accepted") {
        rig.client.clock(14400000U);
        supersede(oldTxnId, newTxnId);

        // the home's must-confirm answer to the superseded refresh changes nothing
        answer(oldTxnId, RoamResult::MME_MUST_CONFIRM_SU_PRESENCE);
        CHECK(rig.outcomes.empty());
        CHECK(rig.client.isPending(ROAMER));
        CHECK(rig.client.isRoamer(ROAMER));

        answer(newTxnId, RoamResult::SUCCESS);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::SUCCESS);
        CHECK(rig.outcomes[0U].onAir);
        CHECK(rig.client.isRoamer(ROAMER));

        // a late answer to the superseded transaction, of either kind, changes nothing
        answer(oldTxnId, RoamResult::SUCCESS);
        answer(oldTxnId, RoamResult::MME_MUST_CONFIRM_SU_PRESENCE);
        CHECK(rig.outcomes.size() == 1U);
        CHECK(rig.client.isRoamer(ROAMER));
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
    }

    SECTION("Link_Up_Resync_Home_Holds_The_SU_Elsewhere_The_SU_Is_Accepted") {
        rig.capable = false;
        rig.client.clock(1U);
        rig.capable = true;
        rig.client.clock(1U);
        supersede(oldTxnId, newTxnId);

        answer(oldTxnId, RoamResult::MME_MUST_CONFIRM_SU_PRESENCE);
        CHECK(rig.outcomes.empty());

        answer(newTxnId, RoamResult::SUCCESS);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::SUCCESS);
        CHECK(rig.outcomes[0U].onAir);
        CHECK(rig.client.isRoamer(ROAMER));
    }

    SECTION("Only_The_Confirmed_Request_Is_Retransmitted") {
        rig.client.clock(14400000U);
        supersede(oldTxnId, newTxnId);
        const std::vector<uint8_t> confirmedBytes = rig.sends.back().data;

        // unanswered until the home timeout: every copy is the Confirmed request, then one on-air FAILED
        for (uint32_t i = 0U; i < 50U; ++i) {
            rig.client.clock(100U);
        }

        REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) > 2U);
        for (size_t i = 1U; i < rig.sends.size(); ++i) {
            if (rig.sends[i].subFunc == NET_SUBFUNC::ROAM_SERVING_REG) {
                CHECK(rig.sends[i].data == confirmedBytes);
            }
        }

        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::FAILED);
        CHECK(rig.outcomes[0U].onAir);

        // the RetryTime hold-off follows the FAILED outcome: a new SU request is held off, not superseded or sent
        const size_t regs = rig.count(NET_SUBFUNC::ROAM_SERVING_REG);
        CHECK(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::HELD_OFF);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == regs);
    }

    SECTION("A_Refusal_Of_The_Confirmed_Request_Still_Denies") {
        rig.client.clock(14400000U);
        supersede(oldTxnId, newTxnId);

        answer(newTxnId, RoamResult::MME_SU_REG_DISALLOWED);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::REJECTED);
        CHECK(rig.outcomes[0U].onAir);
        CHECK_FALSE(rig.client.isRoamer(ROAMER));
        CHECK_FALSE(rig.client.isPending(ROAMER));
    }

    SECTION("Must_Confirm_To_The_Confirmed_Request_Denies_Once_Without_A_Loop") {
        rig.client.clock(14400000U);
        supersede(oldTxnId, newTxnId);

        answer(newTxnId, RoamResult::MME_MUST_CONFIRM_SU_PRESENCE);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::REJECTED);
        CHECK(rig.outcomes[0U].onAir);
        CHECK_FALSE(rig.client.isPending(ROAMER));

        // nothing more is sent: no new request, retransmission or refresh
        answer(oldTxnId, RoamResult::MME_MUST_CONFIRM_SU_PRESENCE);
        for (uint32_t i = 0U; i < 300U; ++i) {
            rig.client.clock(100U);
        }
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
        CHECK(rig.outcomes.size() == 1U);
    }

    SECTION("Without_A_Roaming_Link_The_Request_Joins_The_Pending_One") {
        rig.client.clock(14400000U);
        REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        rig.capable = false;
        CHECK(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::PENDING);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 1U);

        // the next clock fails the pending request, now carrying the SU's wait for an answer
        rig.client.clock(1U);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::FAILED);
        CHECK(rig.outcomes[0U].onAir);
    }
}

TEST_CASE("P25 roaming client Home Deregistration, Query and Serving Deregistration", "[p25][roaming][client]")
{
    ClientRig rig;
    rig.registerRoamer();
    rig.sends.clear();

    SECTION("Home_Deregistration_Roamed") {
        rig.request(NET_SUBFUNC::ROAM_HOME_DEREG, ROAMER, 0x77U, RoamQualifier::ROAMED);
        REQUIRE(rig.homeDeregs.size() == 1U);
        CHECK(rig.homeDeregs[0U].second == RoamQualifier::ROAMED);
        const RoamingMessage rsp = rig.last(NET_SUBFUNC::ROAM_HOME_DEREG_RSP);
        CHECK(rsp.txnId == 0x77U);
        CHECK(rsp.result == RoamResult::SUCCESS);
        CHECK_FALSE(rig.client.isRoamer(ROAMER));
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
    }

    SECTION("Home_Deregistration_Of_A_Client_Roamer_Is_Success") {
        // the client's own roamer record is a record of the SUID even when the host callback finds none
        rig.homeDeregFound = false;
        rig.request(NET_SUBFUNC::ROAM_HOME_DEREG, ROAMER, 0x76U, RoamQualifier::ROAMED);
        CHECK(rig.last(NET_SUBFUNC::ROAM_HOME_DEREG_RSP).result == RoamResult::SUCCESS);
        CHECK_FALSE(rig.client.isRoamer(ROAMER));
    }

    SECTION("Forced_Expiry_Abandons_A_Pending_Refresh") {
        rig.request(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x7FU, RoamQueryType::FORCED);
        rig.capable = false;
        rig.client.clock(1000U);
        rig.capable = true;
        rig.client.clock(1U);
        REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        REQUIRE(rig.client.isPending(ROAMER));

        rig.client.clock(3999U);
        REQUIRE(rig.forcedExpired.size() == 1U);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
        CHECK_FALSE(rig.client.isPending(ROAMER));

        // the refresh answer arrives after the deregistration and must not re-register the SU
        rig.respond(RoamResult::SUCCESS);
        CHECK_FALSE(rig.client.isRoamer(ROAMER));
        CHECK(rig.outcomes.size() == 1U);
    }

    SECTION("Out_Of_Range_SUID_Does_Not_Alias_A_Held_SU") {
        // SUID::pack() masks each field, so this SUID packs to ROAMER's key
        const SUID alias = { ROAMER.netId | (ROAM_MAX_WACN + 1U), ROAMER.sysId, ROAMER.unitId };
        REQUIRE(alias.pack() == ROAMER.pack());

        rig.request(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x80U, RoamQueryType::FORCED);
        CHECK(rig.client.requestRegistration(alias, true) == RoamingClient::RequestResult::NOT_CAPABLE);
        CHECK_FALSE(rig.client.isRoamer(alias));
        CHECK_FALSE(rig.client.isPending(alias));
        RoamingClient::Profile aliasProfile;
        CHECK_FALSE(rig.client.roamerProfile(alias, aliasProfile));
        CHECK_FALSE(rig.client.servingDeregistration(alias));
        rig.client.forget(alias);
        CHECK(rig.client.isRoamer(ROAMER));
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);

        // the Forced-query timer was not reset by the alias, so ROAMER is still deregistered on time
        rig.client.clock(5000U);
        CHECK(rig.forcedExpired.size() == 1U);
    }

    SECTION("Out_Of_Range_SUID_Does_Not_Alias_A_Pending_SU") {
        const SUID alias = { ROAMER.netId, ROAMER.sysId | (ROAM_MAX_SYSID + 1U), ROAMER.unitId };
        REQUIRE(alias.pack() == ROAMER.pack());

        REQUIRE(rig.client.requestRegistration(ROAMER, false) == RoamingClient::RequestResult::SENT);
        CHECK(rig.client.requestRegistration(alias, true) == RoamingClient::RequestResult::NOT_CAPABLE);
        rig.respond(RoamResult::SUCCESS);
        REQUIRE_FALSE(rig.outcomes.empty());
        CHECK(rig.outcomes.back().outcome == RoamingClient::Outcome::SUCCESS);
        CHECK_FALSE(rig.outcomes.back().onAir);
    }

    SECTION("Home_Deregistration_Not_Found_Is_Answered_Success") {
        // BACA 5.5.5(2b), (3): a Home Deregistration is not refused merely because the SU is not present
        rig.homeDeregFound = false;
        rig.request(NET_SUBFUNC::ROAM_HOME_DEREG, SUID{ 0xBB800U, 0x002U, 99U }, 0x78U, RoamQualifier::NON_ROAMED);
        CHECK(rig.last(NET_SUBFUNC::ROAM_HOME_DEREG_RSP).result == RoamResult::SUCCESS);
    }

    SECTION("Normal_Query") {
        rig.request(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x79U, RoamQueryType::NORMAL_HOME);
        RoamingMessage rsp = rig.last(NET_SUBFUNC::ROAM_QUERY_RSP);
        CHECK(rsp.result == RoamResult::SUCCESS);
        CHECK(rsp.interested == 1U);

        rig.request(NET_SUBFUNC::ROAM_QUERY, SUID{ 0xBB800U, 0x002U, 99U }, 0x7AU, RoamQueryType::NORMAL_HOME);
        rsp = rig.last(NET_SUBFUNC::ROAM_QUERY_RSP);
        CHECK(rsp.result == RoamResult::MME_SU_UNKNOWN);
        CHECK(rsp.interested == 0U);
    }

    SECTION("Forced_Query_Without_Reregistration_Deregisters") {
        rig.request(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x7BU, RoamQueryType::FORCED);
        CHECK(rig.regCmds.size() == 1U);
        CHECK(rig.last(NET_SUBFUNC::ROAM_QUERY_RSP).interested == 1U);
        rig.client.clock(4999U);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
        rig.client.clock(1U);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
        REQUIRE(rig.forcedExpired.size() == 1U);
        CHECK(rig.forcedExpired[0U] == ROAMER);
        CHECK_FALSE(rig.client.isRoamer(ROAMER));
    }

    SECTION("Forced_Query_Answered_By_Reregistration") {
        rig.request(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x7CU, RoamQueryType::FORCED);
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        rig.respond(RoamResult::SUCCESS);
        rig.client.clock(5000U);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
        CHECK(rig.forcedExpired.empty());
        CHECK(rig.client.isRoamer(ROAMER));
    }

    SECTION("Serving_Query_Is_Unsupported") {
        rig.request(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x7EU, RoamQueryType::SERVING);
        CHECK(rig.last(NET_SUBFUNC::ROAM_QUERY_RSP).result == RoamResult::GEN_PROC_UNSUPPORTED);
        CHECK(rig.presenceChecks.empty());
    }

    SECTION("Confirmed_Query_Of_A_Present_SU_Is_Processing_Then_Success") {
        rig.request(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x7DU, RoamQueryType::CONFIRMED);
        REQUIRE(rig.presenceChecks.size() == 1U);
        CHECK(rig.presenceChecks[0U] == ROAMER);
        CHECK(rig.client.isPresenceCheck(ROAMER));

        // the provisional answer, by hand from the ROAM_QUERY_RSP layout: version 1, hop count 8, the query's
        //  transaction ID, SUID $BB800.$002.$0003E9, result $55 MME_PROCESSING_HOME_QUERY, interested 1
        REQUIRE(rig.sends.back().subFunc == NET_SUBFUNC::ROAM_QUERY_RSP);
        CHECK(rig.sends.back().data == std::vector<uint8_t>({ 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x7DU, 0x0BU, 0xB8U, 0x00U, 0x00U,
            0x02U, 0x00U, 0x03U, 0xE9U, 0x55U, 0x01U }));

        // the Radio Check is repeated once a second while the SU is silent
        rig.client.clock(999U);
        CHECK(rig.presenceChecks.size() == 1U);
        rig.client.clock(1U);
        CHECK(rig.presenceChecks.size() == 2U);

        REQUIRE(rig.client.presenceConfirmed(ROAMER));
        CHECK_FALSE(rig.client.isPresenceCheck(ROAMER));
        REQUIRE(rig.sends.back().subFunc == NET_SUBFUNC::ROAM_QUERY_RSP);
        CHECK(rig.sends.back().data == std::vector<uint8_t>({ 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x7DU, 0x0BU, 0xB8U, 0x00U, 0x00U,
            0x02U, 0x00U, 0x03U, 0xE9U, 0x00U, 0x01U }));
        CHECK_FALSE(rig.client.presenceConfirmed(ROAMER));

        // nothing more is aired, the SU stays and a retransmitted query gets the final answer again
        rig.client.clock(10000U);
        CHECK(rig.presenceChecks.size() == 2U);
        CHECK(rig.forcedExpired.empty());
        CHECK(rig.client.isRoamer(ROAMER));
        rig.request(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x7DU, RoamQueryType::CONFIRMED);
        CHECK(rig.last(NET_SUBFUNC::ROAM_QUERY_RSP).result == RoamResult::SUCCESS);
        CHECK(rig.presenceChecks.size() == 2U);
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
    }

    SECTION("Confirmed_Query_Of_A_Silent_SU_Is_Processing_Then_Unknown_And_Releases_It") {
        rig.request(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x7DU, RoamQueryType::CONFIRMED);
        CHECK(rig.last(NET_SUBFUNC::ROAM_QUERY_RSP).result == RoamResult::MME_PROCESSING_HOME_QUERY);

        // five transmissions, Nmax, one a second; the SU is not present when the last went unanswered
        for (uint32_t i = 0U; i < 4999U; i += 1U) {
            rig.client.clock(1U);
        }
        CHECK(rig.presenceChecks.size() == ROAM_PRESENCE_CHECK_SENDS);
        CHECK(rig.last(NET_SUBFUNC::ROAM_QUERY_RSP).result == RoamResult::MME_PROCESSING_HOME_QUERY);
        CHECK(rig.client.isRoamer(ROAMER));

        rig.client.clock(1U);
        const RoamingMessage rsp = rig.last(NET_SUBFUNC::ROAM_QUERY_RSP);
        CHECK(rsp.txnId == 0x7DU);
        CHECK(rsp.result == RoamResult::MME_SU_UNKNOWN);
        CHECK(rsp.interested == 0U);
        CHECK_FALSE(rig.client.isRoamer(ROAMER));
        REQUIRE(rig.forcedExpired.size() == 1U);
        CHECK(rig.forcedExpired[0U] == ROAMER);

        // the answer itself tells the home: no Serving Deregistration (BACA 5.5.3(2)(b)(iv)(1))
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
        rig.client.clock(10000U);
        CHECK(rig.presenceChecks.size() == ROAM_PRESENCE_CHECK_SENDS);
    }

    SECTION("Repeated_Confirmed_Query_Starts_One_Check") {
        rig.request(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x7DU, RoamQueryType::CONFIRMED);
        rig.client.clock(500U);

        // a retransmission is answered provisional again; a new transaction for the SU waits on the same check
        rig.request(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x7DU, RoamQueryType::CONFIRMED);
        CHECK(rig.last(NET_SUBFUNC::ROAM_QUERY_RSP).result == RoamResult::MME_PROCESSING_HOME_QUERY);
        rig.request(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x7EU, RoamQueryType::CONFIRMED);
        CHECK(rig.last(NET_SUBFUNC::ROAM_QUERY_RSP).result == RoamResult::MME_PROCESSING_HOME_QUERY);
        CHECK(rig.presenceChecks.size() == 1U);
        CHECK(rig.count(NET_SUBFUNC::ROAM_QUERY_RSP) == 3U);

        REQUIRE(rig.client.presenceConfirmed(ROAMER));
        REQUIRE(rig.count(NET_SUBFUNC::ROAM_QUERY_RSP) == 5U);
        RoamingMessage first;
        RoamingMessage second;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_QUERY_RSP, rig.sends[rig.sends.size() - 2U].data.data(),
            (uint32_t)rig.sends[rig.sends.size() - 2U].data.size(), first) == RoamDecode::OK);
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_QUERY_RSP, rig.sends.back().data.data(), (uint32_t)rig.sends.back().data.size(),
            second) == RoamDecode::OK);
        CHECK(first.txnId == 0x7DU);
        CHECK(second.txnId == 0x7EU);
        CHECK(first.result == RoamResult::SUCCESS);
        CHECK(second.result == RoamResult::SUCCESS);
    }

    SECTION("Confirmed_Query_For_An_SU_Not_Held_Is_Unknown_At_Once") {
        rig.request(NET_SUBFUNC::ROAM_QUERY, SUID{ 0xBB800U, 0x002U, 99U }, 0x7DU, RoamQueryType::CONFIRMED);
        const RoamingMessage rsp = rig.last(NET_SUBFUNC::ROAM_QUERY_RSP);
        CHECK(rsp.result == RoamResult::MME_SU_UNKNOWN);
        CHECK(rsp.interested == 0U);
        CHECK(rig.presenceChecks.empty());
        CHECK(rig.count(NET_SUBFUNC::ROAM_QUERY_RSP) == 1U);
    }

    SECTION("Confirmed_Query_That_Cannot_Be_Aired_Is_Answered_From_The_Registration") {
        rig.presenceAired = false;
        rig.request(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x7DU, RoamQueryType::CONFIRMED);
        const RoamingMessage rsp = rig.last(NET_SUBFUNC::ROAM_QUERY_RSP);
        CHECK(rsp.result == RoamResult::SUCCESS);
        CHECK(rsp.interested == 1U);
        CHECK_FALSE(rig.client.isPresenceCheck(ROAMER));
        CHECK(rig.count(NET_SUBFUNC::ROAM_QUERY_RSP) == 1U);
    }

    SECTION("Confirmed_Query_Of_An_SU_Released_During_The_Check_Is_Unknown") {
        rig.request(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x7DU, RoamQueryType::CONFIRMED);
        rig.request(NET_SUBFUNC::ROAM_HOME_DEREG, ROAMER, 0x90U, RoamQualifier::ROAMED);
        CHECK_FALSE(rig.client.presenceConfirmed(ROAMER));
        rig.client.clock(1U);
        CHECK(rig.last(NET_SUBFUNC::ROAM_QUERY_RSP).result == RoamResult::MME_SU_UNKNOWN);
        CHECK_FALSE(rig.client.isPresenceCheck(ROAMER));

        // the home released it, so this site does not release it again
        CHECK(rig.forcedExpired.empty());
    }

    SECTION("Serving_Deregistration_And_Forget") {
        CHECK(rig.client.servingDeregistration(ROAMER));
        const RoamingMessage dereg = rig.last(NET_SUBFUNC::ROAM_SERVING_DEREG);
        CHECK(dereg.suid == ROAMER);
        CHECK(dereg.serving == RfssIdentity{ 0xBB800U, 0x001U, 0x01U });
        CHECK_FALSE(rig.client.isRoamer(ROAMER));
        CHECK_FALSE(rig.client.servingDeregistration(ROAMER));

        rig.registerRoamer();
        rig.sends.clear();
        rig.client.forget(ROAMER);
        CHECK_FALSE(rig.client.isRoamer(ROAMER));
        CHECK(rig.sends.empty());
    }

    SECTION("Unknown_Request_And_Malformed_Messages") {
        const uint8_t header[6U] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x42U };
        rig.client.processMessage(0x1EU, header, sizeof(header));
        const RoamingMessage gen = rig.last(NET_SUBFUNC::ROAM_GEN_RSP);
        CHECK(gen.rejectedSubFunc == 0x1EU);
        CHECK(gen.result == RoamResult::GEN_PROC_UNSUPPORTED);
        CHECK(gen.txnId == 0x42U);

        rig.sends.clear();
        rig.client.processMessage(0x1FU, header, sizeof(header));
        const uint8_t shortRsp[20U] = { 0x01U };
        rig.client.processMessage(NET_SUBFUNC::ROAM_SERVING_REG_RSP, shortRsp, sizeof(shortRsp));
        CHECK(rig.sends.empty());
    }
}

TEST_CASE("P25 roaming client does not hold a roamer deregistered while its outcome is delivered", "[p25][roaming][client]")
{
    ClientRig rig;

    // the RF thread deregistering the unit while the outcome callback admits it (Control::processUnitDereg reports a
    //  roamer it finds held to the home), reproduced on one thread by deregistering from inside the callback
    const std::function<void(const SUID&)> deregister = [&rig](const SUID& suid) {
        if (rig.client.isRoamer(suid)) {
            rig.client.servingDeregistration(suid);
        }
    };

    SECTION("First_Registration") {
        rig.inOutcome = deregister;
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        rig.respond(RoamResult::SUCCESS);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].onAir);
    }

    SECTION("Timer_Refresh") {
        rig.registerRoamer();
        rig.outcomes.clear();
        rig.inOutcome = deregister;
        rig.client.clock(14400000U);
        REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
        rig.respond(RoamResult::SUCCESS);
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK_FALSE(rig.outcomes[0U].onAir);
    }

    // the home is told once, and the client neither holds the unit nor refreshes its registration afterwards
    CHECK_FALSE(rig.client.isRoamer(ROAMER));
    CHECK_FALSE(rig.client.isPending(ROAMER));
    REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
    CHECK(rig.last(NET_SUBFUNC::ROAM_SERVING_DEREG).suid == ROAMER);

    rig.inOutcome = nullptr;
    const size_t regs = rig.count(NET_SUBFUNC::ROAM_SERVING_REG);
    rig.client.clock(14400000U);
    rig.client.clock(14400000U);
    CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == regs);
    CHECK_FALSE(rig.client.isRoamer(ROAMER));
}

TEST_CASE("P25 roaming client answers a request of an unknown version with the version reject and drops a response", "[p25][roaming][client]")
{
    ClientRig rig;

    // a Home Deregistration request, exactly as the home would encode it
    RoamingMessage request;
    request.subFunc = NET_SUBFUNC::ROAM_HOME_DEREG;
    request.txnId = 0x01020304U;
    request.suid = ROAMER;
    request.qualifier = RoamQualifier::ROAMED;
    uint8_t buffer[MSG_ROAM_MAX_LEN];
    const uint32_t length = P25Roaming::encode(request, buffer, sizeof(buffer));
    REQUIRE(length > 0U);

    SECTION("Request_Of_Unknown_Version_Is_Answered_GEN_PROC_UNSUPPORTED") {
        // version 0 and every version above the one this build implements are unknown
        for (const uint8_t version : { 0x00U, 0x02U, 0xFFU }) {
            INFO("version " << (uint32_t)version);
            rig.sends.clear();
            buffer[0U] = version;
            rig.client.processMessage(NET_SUBFUNC::ROAM_HOME_DEREG, buffer, length);

            // the answer names the request's sub-function and transaction ID, and is a version 1 message
            REQUIRE(rig.sends.size() == 1U);
            CHECK(rig.sends[0U].subFunc == NET_SUBFUNC::ROAM_GEN_RSP);
            CHECK(rig.sends[0U].data == std::vector<uint8_t>({ 0x01U, 0x08U, 0x01U, 0x02U, 0x03U, 0x04U, 0x04U, 0x1CU }));
            CHECK(rig.homeDeregs.empty());
        }

        // a Query is answered the same way, and so is a sub-function this build does not know
        rig.sends.clear();
        const uint8_t query[6U] = { 0x02U, 0x08U, 0x00U, 0x00U, 0x00U, 0x42U };
        rig.client.processMessage(NET_SUBFUNC::ROAM_QUERY, query, sizeof(query));
        rig.client.processMessage(0x1EU, query, sizeof(query));
        REQUIRE(rig.sends.size() == 2U);
        CHECK(rig.sends[0U].data == std::vector<uint8_t>({ 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x42U, 0x06U, 0x1CU }));
        CHECK(rig.sends[1U].data == std::vector<uint8_t>({ 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x42U, 0x1EU, 0x1CU }));
        CHECK(rig.regCmds.empty());
    }

    SECTION("Request_Without_A_Complete_Header_Is_Dropped") {
        buffer[0U] = 0x02U;
        rig.client.processMessage(NET_SUBFUNC::ROAM_HOME_DEREG, buffer, ROAM_HEADER_LEN - 1U);
        CHECK(rig.sends.empty());
    }

    SECTION("Response_Of_Unknown_Version_Is_Dropped") {
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        const RoamingMessage reg = rig.last(NET_SUBFUNC::ROAM_SERVING_REG);
        const size_t sentBefore = rig.sends.size();

        RoamingMessage rsp;
        rsp.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        rsp.txnId = reg.txnId;
        rsp.suid = reg.suid;
        rsp.result = RoamResult::SUCCESS;
        rsp.expires = ROAM_DEFAULT_EXPIRES;
        rsp.access = RoamAccess::FULL;
        uint8_t rspBuffer[MSG_ROAM_MAX_LEN];
        const uint32_t rspLength = P25Roaming::encode(rsp, rspBuffer, sizeof(rspBuffer));
        REQUIRE(rspLength > 0U);
        rspBuffer[0U] = 0x02U;
        rig.client.processMessage(NET_SUBFUNC::ROAM_SERVING_REG_RSP, rspBuffer, rspLength);

        // no answer, no outcome, and the transaction is still pending for a response it understands
        CHECK(rig.sends.size() == sentBefore);
        CHECK(rig.outcomes.empty());
        CHECK_FALSE(rig.client.isRoamer(ROAMER));
        rig.respond(RoamResult::SUCCESS);
        CHECK(rig.client.isRoamer(ROAMER));
        REQUIRE(rig.outcomes.size() == 1U);
        CHECK(rig.outcomes[0U].outcome == RoamingClient::Outcome::SUCCESS);

        // a general response of an unknown version is dropped too
        const uint8_t genRsp[8U] = { 0x02U, 0x08U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x1CU };
        rig.sends.clear();
        rig.outcomes.clear();
        rig.client.processMessage(NET_SUBFUNC::ROAM_GEN_RSP, genRsp, sizeof(genRsp));
        CHECK(rig.sends.empty());
        CHECK(rig.outcomes.empty());
    }
}

TEST_CASE("P25 roaming client encodes its messages in the version the link negotiated", "[p25][roaming][client]")
{
    ClientRig rig;

    SECTION("Provider_Is_Consulted_For_Every_Message") {
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        CHECK(rig.versionCalls == 1U);
        REQUIRE(rig.sends.size() == 1U);
        CHECK(rig.sends[0U].data[0U] == ROAM_VERSION);

        // the answer to a request is encoded with it as well
        const uint8_t unknown[ROAM_HEADER_LEN] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x42U };
        rig.client.processMessage(0x1EU, unknown, sizeof(unknown));
        CHECK(rig.versionCalls == 2U);
        REQUIRE(rig.sends.size() == 2U);
        CHECK(rig.sends[1U].data[0U] == ROAM_VERSION);

        // only version 1 exists, so the bytes on the wire are those the unversioned client produced
        RoamingMessage reg;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG, rig.sends[0U].data.data(), (uint32_t)rig.sends[0U].data.size(), reg) ==
            RoamDecode::OK);
        CHECK(reg.version == ROAM_VERSION);
        CHECK(reg.suid == ROAMER);
    }

    SECTION("A_Version_This_Build_Does_Not_Implement_Falls_Back_To_The_Implemented_One") {
        for (const uint8_t version : { 0x00U, 0x02U, 0xFFU }) {
            INFO("version " << (uint32_t)version);
            rig.sends.clear();
            rig.version = version;
            REQUIRE(rig.client.requestRegistration(SUID{ 0xBB800U, 0x002U, 1000U + version }, true) == RoamingClient::RequestResult::SENT);
            REQUIRE(rig.sends.size() == 1U);
            CHECK(rig.sends[0U].subFunc == NET_SUBFUNC::ROAM_SERVING_REG);
            CHECK(rig.sends[0U].data[0U] == ROAM_VERSION);
        }
    }

    SECTION("Without_A_Provider_The_Implemented_Version_Is_Used") {
        RoamingClient bare(5000U);
        std::vector<ClientSend> sent;
        bare.setContextProvider([](RfssIdentity& serving) {
            serving = RfssIdentity{ 0xBB800U, 0x001U, 0x01U };
            return true;
        });
        bare.setSender([&sent](uint8_t subFunc, const uint8_t* data, uint32_t length) {
            ClientSend send;
            send.subFunc = subFunc;
            send.data.assign(data, data + length);
            sent.push_back(send);
            return true;
        });
        REQUIRE(bare.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        REQUIRE(sent.size() == 1U);
        CHECK(sent[0U].data[0U] == ROAM_VERSION);
    }
}

namespace {
    /**
     * @brief One WUID binding callback invocation.
     */
    struct BindingCall {
        uint32_t wuid = 0U;                     //!< WUID asked about.
        bool bound = false;                     //!< Flag indicating the FNE binds the WUID.
        SUID suid;                              //!< SU the WUID names.
        SGID sgid;                              //!< Group homed elsewhere the SU holds.
    };
} // namespace

TEST_CASE("RoamingClient asks the FNE which unit a WUID names", "[p25][roaming][wuid][locreg]")
{
    RoamingClient client(5000U);
    bool capable = true;
    std::vector<ClientSend> sends;
    std::vector<BindingCall> calls;
    client.setContextProvider([&capable](RfssIdentity& serving) {
        serving = RfssIdentity{ 0xBB800U, 0x001U, 0x01U };
        return capable;
    });
    client.setSender([&sends](uint8_t subFunc, const uint8_t* data, uint32_t length) {
        ClientSend send;
        send.subFunc = subFunc;
        send.data.assign(data, data + length);
        sends.push_back(send);
        return true;
    });
    client.setWuidBindingCallback([&calls](uint32_t wuid, bool bound, const SUID& suid, const SGID& sgid) {
        BindingCall call;
        call.wuid = wuid;
        call.bound = bound;
        call.suid = suid;
        call.sgid = sgid;
        calls.push_back(call);
    });

    const uint32_t wuid = 9000000U;
    REQUIRE(client.queryWuid(wuid));
    REQUIRE(sends.size() == 1U);
    REQUIRE(sends[0U].subFunc == NET_SUBFUNC::ROAM_HOST_WUID_QUERY);
    RoamingMessage query;
    REQUIRE(P25Roaming::decode(sends[0U].subFunc, sends[0U].data.data(), (uint32_t)sends[0U].data.size(), query) == RoamDecode::OK);
    CHECK(query.wuid == wuid);

    // a repeat while it is open sends nothing new; the open query is retransmitted unchanged
    CHECK(client.queryWuid(wuid));
    CHECK(sends.size() == 1U);
    client.clock(1000U);
    REQUIRE(sends.size() == 2U);
    CHECK(sends[1U].data == sends[0U].data);

    RoamingMessage rsp;
    rsp.subFunc = NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP;
    rsp.wuid = wuid;
    rsp.result = RoamResult::SUCCESS;
    rsp.suid = { 0xBB800U, 0x002U, 1001U };
    rsp.sgid = { 0xBB800U, 0x002U, 0x0042U };
    uint8_t buffer[MSG_ROAM_MAX_LEN];

    SECTION("an answer to another transaction is dropped; the matching answer names the unit and its group") {
        rsp.txnId = query.txnId + 1U;
        uint32_t len = P25Roaming::encode(rsp, buffer, sizeof(buffer));
        REQUIRE(len > 0U);
        client.processMessage(rsp.subFunc, buffer, len);
        CHECK(calls.empty());

        rsp.txnId = query.txnId;
        len = P25Roaming::encode(rsp, buffer, sizeof(buffer));
        client.processMessage(rsp.subFunc, buffer, len);
        REQUIRE(calls.size() == 1U);
        CHECK(calls[0U].wuid == wuid);
        CHECK(calls[0U].bound);
        CHECK(calls[0U].suid == rsp.suid);
        CHECK(calls[0U].sgid == rsp.sgid);

        // a duplicate answer finds no open query
        client.processMessage(rsp.subFunc, buffer, len);
        CHECK(calls.size() == 1U);
    }

    SECTION("a refusal is not bound") {
        rsp.txnId = query.txnId;
        rsp.result = RoamResult::MME_SU_UNKNOWN;
        const uint32_t len = P25Roaming::encode(rsp, buffer, sizeof(buffer));
        client.processMessage(rsp.subFunc, buffer, len);
        REQUIRE(calls.size() == 1U);
        CHECK_FALSE(calls[0U].bound);
        CHECK(calls[0U].suid.unitId == 0U);
    }

    SECTION("an FNE without the query answers it as an unknown procedure: not bound") {
        RoamingMessage gen;
        gen.subFunc = NET_SUBFUNC::ROAM_GEN_RSP;
        gen.txnId = query.txnId;
        gen.rejectedSubFunc = NET_SUBFUNC::ROAM_HOST_WUID_QUERY;
        gen.result = RoamResult::GEN_PROC_UNSUPPORTED;
        const uint32_t len = P25Roaming::encode(gen, buffer, sizeof(buffer));
        REQUIRE(len > 0U);
        client.processMessage(gen.subFunc, buffer, len);
        REQUIRE(calls.size() == 1U);
        CHECK(calls[0U].wuid == wuid);
        CHECK_FALSE(calls[0U].bound);
    }

    SECTION("no answer within the home timeout: not bound") {
        client.clock(3999U);
        CHECK(calls.empty());
        client.clock(1U);
        REQUIRE(calls.size() == 1U);
        CHECK_FALSE(calls[0U].bound);
    }

    SECTION("the link lost: not bound") {
        capable = false;
        client.clock(10U);
        REQUIRE(calls.size() == 1U);
        CHECK_FALSE(calls[0U].bound);
        CHECK_FALSE(client.queryWuid(wuid));
    }
}

TEST_CASE("RoamingClient asks nothing for an out-of-range WUID or without a roaming link", "[p25][roaming][wuid][locreg]")
{
    RoamingClient client(5000U);
    bool capable = true;
    size_t sent = 0U;
    client.setContextProvider([&capable](RfssIdentity& serving) {
        serving = RfssIdentity{ 0xBB800U, 0x001U, 0x01U };
        return capable;
    });
    client.setSender([&sent](uint8_t, const uint8_t*, uint32_t) {
        ++sent;
        return true;
    });

    CHECK_FALSE(client.queryWuid(0U));
    CHECK_FALSE(client.queryWuid(ROAM_MAX_WUID + 1U));
    capable = false;
    CHECK_FALSE(client.queryWuid(9000000U));
    CHECK(sent == 0U);
}
