// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 */

#include <catch2/catch_test_macros.hpp>

#include "fne/network/P25RoamingService.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/RTPFNEHeader.h"

#include <cstring>
#include <memory>
#include <set>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    const uint32_t WACN = 0xDEE00U;
    const uint32_t SYS_SERVING = 0x13BU;                                            // system of this FNE and its sites
    const uint32_t SYS_HOME = 0x911U;                                               // home system of the roamers

    const uint32_t POOL_START = 9000000U;
    const uint32_t POOL_END = 9000003U;                                             // four system WUIDs
    const uint64_t HOLD_MS = 60000U;                                                // reservation hold used by these tests

    const P25RoamingLink SITE_1 = { 1001U, false };                                 // site host with system WUIDs
    const P25RoamingLink SITE_2 = { 1002U, false };                                 // site host with system WUIDs
    const P25RoamingLink SITE_OLD = { 1003U, false };                               // site host assigning its own WUIDs
    const P25RoamingLink HOME_FNE = { 2001U, false };                               // FNE of the roamers' home system

    const RfssIdentity SERVING_RFSS = { WACN, SYS_SERVING, 0x01U };

    const SUID ROAMER_X = { WACN, SYS_HOME, 0x001234U };
    const SUID ROAMER_Y = { WACN, SYS_HOME, 0x001235U };
    const SUID ROAMER_Z = { WACN, SYS_HOME, 0x001236U };
    const SUID ROAMER_W = { WACN, SYS_HOME, 0x001237U };
    const SUID ROAMER_V = { WACN, SYS_HOME, 0x001238U };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One message the P25RoamingService asked its host to send.
     */
    struct SentMessage {
        P25RoamingLink link;                        //!< Destination link.
        uint8_t subFunc = 0U;                       //!< ROAMING sub-function.
        std::vector<uint8_t> data;                  //!< Encoded message.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Records what the P25RoamingService sends and answers its lookups for a serving FNE with no home units.
     */
    class FakeHost : public P25RoamingServiceHost {
    public:
        /**
         * @brief Records a message the service sends.
         * @param link Destination link.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Message bytes.
         * @param length Message length in bytes.
         * @returns bool Always true.
         */
        bool sendRoaming(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length) override
        {
            SentMessage sentMessage;
            sentMessage.link = link;
            sentMessage.subFunc = subFunc;
            sentMessage.data.assign(data, data + length);
            sent.push_back(sentMessage);
            return true;
        }
        /**
         * @brief No home unit is authorized here.
         * @param unitId Unit ID.
         * @returns bool Always false.
         */
        bool isHomeUnitAuthorized(uint32_t unitId) override { (void)unitId; return false; }
        /**
         * @brief No home unit is registered on a local site.
         * @param unitId Unit ID.
         * @returns uint32_t Always 0.
         */
        uint32_t findLocalUnitPeer(uint32_t unitId) override { (void)unitId; return 0U; }
        /**
         * @brief Ignores a local registration removal.
         * @param peerId Peer ID.
         * @param unitId Unit ID.
         */
        void removeLocalUnitRegistration(uint32_t peerId, uint32_t unitId) override { (void)peerId; (void)unitId; }
        /**
         * @brief Ignores a route write.
         * @param suid SUID.
         * @param link Link.
         */
        void setUnitRoute(const SUID& suid, const P25RoamingLink& link) override { (void)suid; (void)link; }
        /**
         * @brief Ignores a route removal.
         * @param suid SUID.
         * @param link Link.
         */
        void eraseUnitRoute(const SUID& suid, const P25RoamingLink& link) override { (void)suid; (void)link; }

        std::vector<SentMessage> sent;              //!< Messages sent, in order.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief A serving FNE with two site hosts that take system WUIDs, one that assigns its own, and the link toward
     *  the roamers' home system.
     */
    class ServingFne {
    public:
        /**
         * @brief Initializes a new instance of the ServingFne class.
         * @param poolStart First system WUID (0 for no pool).
         * @param poolEnd Last system WUID.
         * @param holdOver Flag indicating the service is past its start-up WUID hold-off (it started at time 0 and has
         *  seen ROAM_WUID_STARTUP_HOLD_MS); otherwise the hold-off starts at the first time the test passes it.
         */
        explicit ServingFne(uint32_t poolStart = POOL_START, uint32_t poolEnd = POOL_END, bool holdOver = true) :
            host(),
            service(new P25RoamingService(&host)),
            txnId(0x1000U)
        {
            start(poolStart, poolEnd, holdOver);
        }

        /**
         * @brief Replaces the service with a new one, as when the FNE restarts, and brings every link up again. The new
         *  service is inside its start-up WUID hold-off until the test ends it.
         * @param poolStart First system WUID.
         * @param poolEnd Last system WUID.
         */
        void restart(uint32_t poolStart = POOL_START, uint32_t poolEnd = POOL_END)
        {
            service.reset(new P25RoamingService(&host));
            host.sent.clear();
            start(poolStart, poolEnd, false);
        }

        /**
         * @brief Sends a Serving Registration from a site host and answers it from the home with the given result.
         * @param site Site host link.
         * @param suid Roaming SUID.
         * @param offered WUID the host offers (written with the WUID field only when withWuid is set).
         * @param result Home result.
         * @param withWuid Flag indicating the Serving Registration carries the WUID field.
         * @param nowMs Current time in milliseconds.
         * @param presence Presence the Serving Registration states.
         * @returns RoamingMessage Response relayed to the site host (subFunc 0 when none was relayed).
         */
        RoamingMessage registerAt(const P25RoamingLink& site, const SUID& suid, uint32_t offered, uint8_t result = RoamResult::SUCCESS,
            bool withWuid = true, uint64_t nowMs = 0U, uint8_t presence = RoamPresence::CONFIRMED)
        {
            const uint32_t txn = send(site, suid, offered, withWuid, nowMs, presence);
            return answer(site, suid, txn, result, nowMs);
        }

        /**
         * @brief Sends a Serving Registration from a site host without answering it.
         * @param site Site host link.
         * @param suid Roaming SUID.
         * @param offered WUID the host offers.
         * @param withWuid Flag indicating the Serving Registration carries the WUID field.
         * @param nowMs Current time in milliseconds.
         * @param presence Presence the Serving Registration states.
         * @returns uint32_t Transaction ID.
         */
        uint32_t send(const P25RoamingLink& site, const SUID& suid, uint32_t offered, bool withWuid = true, uint64_t nowMs = 0U,
            uint8_t presence = RoamPresence::CONFIRMED)
        {
            RoamingMessage reg;
            reg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
            reg.txnId = ++txnId;
            reg.suid = suid;
            reg.serving = SERVING_RFSS;
            reg.presence = presence;
            reg.hasWuid = withWuid;
            reg.wuid = offered;
            deliver(site, reg, nowMs);
            return reg.txnId;
        }

        /**
         * @brief Answers a forwarded Serving Registration from the home.
         * @param site Site host link the response is relayed to.
         * @param suid Roaming SUID.
         * @param txn Transaction ID.
         * @param result Home result.
         * @param nowMs Current time in milliseconds.
         * @returns RoamingMessage Response relayed to the site host (subFunc 0 when none was relayed).
         */
        RoamingMessage answer(const P25RoamingLink& site, const SUID& suid, uint32_t txn, uint8_t result, uint64_t nowMs = 0U)
        {
            RoamingMessage rsp;
            rsp.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
            rsp.txnId = txn;
            rsp.suid = suid;
            rsp.result = result;
            if (result == RoamResult::SUCCESS) {
                rsp.expires = ROAM_DEFAULT_EXPIRES;
                rsp.access = RoamAccess::FULL;
            }

            const size_t before = host.sent.size();
            deliver(HOME_FNE, rsp, nowMs);
            for (size_t i = before; i < host.sent.size(); i++) {
                if (host.sent[i].link == site && host.sent[i].subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP) {
                    RoamingMessage relayed;
                    REQUIRE(P25Roaming::decode(host.sent[i].subFunc, host.sent[i].data.data(), (uint32_t)host.sent[i].data.size(),
                        relayed) == RoamDecode::OK);
                    return relayed;
                }
            }

            return RoamingMessage();
        }

        /**
         * @brief Delivers an encoded message to the service.
         * @param from Ingress link.
         * @param msg Message.
         * @param nowMs Current time in milliseconds.
         */
        void deliver(const P25RoamingLink& from, const RoamingMessage& msg, uint64_t nowMs = 0U)
        {
            uint8_t buffer[MSG_ROAM_MAX_LEN];
            const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
            REQUIRE(length > 0U);
            service->process(from, msg.subFunc, buffer, length, nowMs);
        }

        /**
         * @brief Gets the last message of a sub-function sent toward a link.
         * @param link Link.
         * @param subFunc ROAMING sub-function.
         * @returns const SentMessage* Message, or nullptr when none was sent.
         */
        const SentMessage* last(const P25RoamingLink& link, uint8_t subFunc) const
        {
            for (auto it = host.sent.rbegin(); it != host.sent.rend(); ++it) {
                if (it->link == link && it->subFunc == subFunc) {
                    return &(*it);
                }
            }

            return nullptr;
        }

        FakeHost host;                              //!< Service host.
        std::unique_ptr<P25RoamingService> service; //!< Service under test.
        uint32_t txnId;                             //!< Last transaction ID used by a site host.

    private:
        /**
         * @brief Sets the identity and pool and brings every link up.
         * @param poolStart First system WUID.
         * @param poolEnd Last system WUID.
         * @param holdOver Flag indicating the start-up WUID hold-off is ended before the test runs.
         */
        void start(uint32_t poolStart, uint32_t poolEnd, bool holdOver)
        {
            service->setIdentity(WACN, SYS_SERVING, ROAM_DEFAULT_EXPIRES);
            service->setWuidPool(poolStart, poolEnd, HOLD_MS);
            service->linkUp(SITE_1, true, false, WACN, SYS_SERVING, true, ROAM_VERSION, true);
            service->linkUp(SITE_2, true, false, WACN, SYS_SERVING, true, ROAM_VERSION, true);
            service->linkUp(SITE_OLD, true, false, WACN, SYS_SERVING, true, ROAM_VERSION, false);
            service->linkUp(HOME_FNE, true, true, WACN, SYS_HOME, true);
            if (holdOver) {
                service->clock(0U);
                service->clock(ROAM_WUID_STARTUP_HOLD_MS);
            }
        }
    };
} // namespace

TEST_CASE("P25 roaming system WUIDs: two roamers at two sites never share a WUID", "[p25][fne][roaming][wuid]")
{
    ServingFne fne;
    REQUIRE(fne.service->linkSystemWuid(SITE_1));
    REQUIRE(fne.service->linkSystemWuid(SITE_2));

    // both sites would take the first WUID of their own pool, the defect of site-local assignment
    const RoamingMessage atSite1 = fne.registerAt(SITE_1, ROAMER_X, POOL_START);
    const RoamingMessage atSite2 = fne.registerAt(SITE_2, ROAMER_Y, POOL_START);
    REQUIRE(atSite1.hasWuid);
    REQUIRE(atSite2.hasWuid);
    CHECK(atSite1.wuid == POOL_START);
    CHECK(atSite2.wuid == POOL_START + 1U);
    CHECK(atSite1.wuid != atSite2.wuid);

    SUID owner;
    REQUIRE(fne.service->systemWuidOwner(POOL_START, owner));
    CHECK(owner == ROAMER_X);
    REQUIRE(fne.service->systemWuidOwner(POOL_START + 1U, owner));
    CHECK(owner == ROAMER_Y);
    CHECK(fne.service->systemWuidCount() == 2U);
}

TEST_CASE("P25 roaming system WUIDs: the WUID field never leaves the system", "[p25][fne][roaming][wuid]")
{
    ServingFne fne;
    const uint32_t txn = fne.send(SITE_1, ROAMER_X, POOL_START + 2U);

    // the request toward the home is the 21 octet form, with nothing of the site's WUID in it
    const SentMessage* forwarded = fne.last(HOME_FNE, NET_SUBFUNC::ROAM_SERVING_REG);
    REQUIRE(forwarded != nullptr);
    CHECK(forwarded->data.size() == MSG_ROAM_SERVING_REG_LEN);

    // a home that sent the field would be dropped, as would a site that did not negotiate it
    RoamingMessage rsp;
    rsp.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
    rsp.txnId = txn;
    rsp.suid = ROAMER_X;
    rsp.result = RoamResult::SUCCESS;
    rsp.expires = ROAM_DEFAULT_EXPIRES;
    rsp.access = RoamAccess::FULL;
    rsp.hasWuid = true;
    rsp.wuid = POOL_START;
    const size_t before = fne.host.sent.size();
    fne.deliver(HOME_FNE, rsp);
    CHECK(fne.host.sent.size() == before);
    CHECK(fne.service->systemWuidCount() == 0U);

    fne.send(SITE_OLD, ROAMER_Y, POOL_START);
    CHECK(fne.host.sent.size() == before);

    // the success reaches the site with the WUID it offered, which no other unit holds, in the 24 octet form
    const RoamingMessage relayed = fne.answer(SITE_1, ROAMER_X, txn, RoamResult::SUCCESS);
    REQUIRE(relayed.hasWuid);
    CHECK(relayed.wuid == POOL_START + 2U);
    const SentMessage* sent = fne.last(SITE_1, NET_SUBFUNC::ROAM_SERVING_REG_RSP);
    REQUIRE(sent != nullptr);
    CHECK(sent->data.size() == MSG_ROAM_SERVING_REG_RSP_WUID_LEN);
}

TEST_CASE("P25 roaming system WUIDs: a roamer keeps its WUID as it moves between sites", "[p25][fne][roaming][wuid]")
{
    ServingFne fne;
    const RoamingMessage first = fne.registerAt(SITE_1, ROAMER_X, POOL_START + 2U);
    REQUIRE(first.hasWuid);
    CHECK(first.wuid == POOL_START + 2U);

    // site 2 would take its own first free WUID; the roamer keeps the one it holds
    const RoamingMessage moved = fne.registerAt(SITE_2, ROAMER_X, POOL_START);
    REQUIRE(moved.hasWuid);
    CHECK(moved.wuid == POOL_START + 2U);
    CHECK(fne.service->systemWuidCount() == 1U);

    // the previous site is deregistered (one serving RFSS at a time), and its late answer frees nothing
    const SentMessage* dereg = fne.last(SITE_1, NET_SUBFUNC::ROAM_HOME_DEREG);
    REQUIRE(dereg != nullptr);
    RoamingMessage deregMsg;
    REQUIRE(P25Roaming::decode(dereg->subFunc, dereg->data.data(), (uint32_t)dereg->data.size(), deregMsg) == RoamDecode::OK);
    RoamingMessage deregRsp;
    deregRsp.subFunc = NET_SUBFUNC::ROAM_HOME_DEREG_RSP;
    deregRsp.txnId = deregMsg.txnId;
    deregRsp.suid = ROAMER_X;
    deregRsp.result = RoamResult::SUCCESS;
    fne.deliver(SITE_1, deregRsp);

    // nor does a Serving Deregistration from the site the roamer left
    RoamingMessage lateDereg;
    lateDereg.subFunc = NET_SUBFUNC::ROAM_SERVING_DEREG;
    lateDereg.txnId = 0x7001U;
    lateDereg.suid = ROAMER_X;
    lateDereg.serving = SERVING_RFSS;
    fne.deliver(SITE_1, lateDereg);

    uint32_t wuid = 0U;
    REQUIRE(fne.service->systemWuid(ROAMER_X, wuid));
    CHECK(wuid == POOL_START + 2U);

    P25RoamingService::ServingRecord record;
    REQUIRE(fne.service->servingRecord(ROAMER_X, record));
    CHECK(record.link == SITE_2);
    CHECK(record.wuid == POOL_START + 2U);
}

TEST_CASE("P25 roaming system WUIDs: simultaneous registrations at two sites give one WUID", "[p25][fne][roaming][wuid]")
{
    ServingFne fne;

    // both sites send before either is answered, and the answers come back reversed
    const uint32_t txn1 = fne.send(SITE_1, ROAMER_X, POOL_START);
    const uint32_t txn2 = fne.send(SITE_2, ROAMER_X, POOL_START + 1U);
    const RoamingMessage at2 = fne.answer(SITE_2, ROAMER_X, txn2, RoamResult::SUCCESS);
    const RoamingMessage at1 = fne.answer(SITE_1, ROAMER_X, txn1, RoamResult::SUCCESS);
    REQUIRE(at1.hasWuid);
    REQUIRE(at2.hasWuid);
    CHECK(at1.wuid == at2.wuid);
    CHECK(fne.service->systemWuidCount() == 1U);

    // the record stays with the later registration, and the earlier site is deregistered
    P25RoamingService::ServingRecord record;
    REQUIRE(fne.service->servingRecord(ROAMER_X, record));
    CHECK(record.link == SITE_2);
    CHECK(fne.last(SITE_1, NET_SUBFUNC::ROAM_HOME_DEREG) != nullptr);

    // a second roamer at either site cannot take that WUID
    const RoamingMessage other = fne.registerAt(SITE_1, ROAMER_Y, at1.wuid);
    REQUIRE(other.hasWuid);
    CHECK(other.wuid != at1.wuid);
}

TEST_CASE("P25 roaming system WUIDs: a WUID is reused only after it is released", "[p25][fne][roaming][wuid]")
{
    SECTION("serving deregistration from the serving site") {
        ServingFne fne;
        const RoamingMessage x = fne.registerAt(SITE_1, ROAMER_X, POOL_START);
        REQUIRE(x.wuid == POOL_START);

        // held: another roamer offering it gets another WUID
        CHECK(fne.registerAt(SITE_2, ROAMER_Y, POOL_START).wuid == POOL_START + 1U);

        // a deregistration from a site that does not serve the roamer releases nothing
        RoamingMessage dereg;
        dereg.subFunc = NET_SUBFUNC::ROAM_SERVING_DEREG;
        dereg.txnId = 0x7001U;
        dereg.suid = ROAMER_X;
        dereg.serving = SERVING_RFSS;
        fne.deliver(SITE_2, dereg);
        uint32_t wuid = 0U;
        CHECK(fne.service->systemWuid(ROAMER_X, wuid));

        // the serving site's deregistration (a unit deregistration or the WUID timer, the one expiry authority)
        dereg.txnId = 0x7002U;
        fne.deliver(SITE_1, dereg);
        CHECK_FALSE(fne.service->systemWuid(ROAMER_X, wuid));
        CHECK(fne.registerAt(SITE_2, ROAMER_Z, 0U).wuid == POOL_START);
    }

    SECTION("home deregistration answered by the serving site") {
        ServingFne fne;
        REQUIRE(fne.registerAt(SITE_1, ROAMER_X, POOL_START).wuid == POOL_START);

        RoamingMessage homeDereg;
        homeDereg.subFunc = NET_SUBFUNC::ROAM_HOME_DEREG;
        homeDereg.txnId = 0x8001U;
        homeDereg.suid = ROAMER_X;
        homeDereg.qualifier = RoamQualifier::ROAMED;
        fne.deliver(HOME_FNE, homeDereg);
        const SentMessage* toSite = fne.last(SITE_1, NET_SUBFUNC::ROAM_HOME_DEREG);
        REQUIRE(toSite != nullptr);

        uint32_t wuid = 0U;
        CHECK(fne.service->systemWuid(ROAMER_X, wuid));

        RoamingMessage rsp;
        rsp.subFunc = NET_SUBFUNC::ROAM_HOME_DEREG_RSP;
        rsp.txnId = 0x8001U;
        rsp.suid = ROAMER_X;
        rsp.result = RoamResult::SUCCESS;
        fne.deliver(SITE_1, rsp);
        CHECK_FALSE(fne.service->systemWuid(ROAMER_X, wuid));
        CHECK(fne.registerAt(SITE_2, ROAMER_Y, 0U).wuid == POOL_START);
    }

    SECTION("home refuses a registration of a roamer the site held") {
        ServingFne fne;
        REQUIRE(fne.registerAt(SITE_1, ROAMER_X, POOL_START).wuid == POOL_START);

        // the site releases a refused roamer without a Serving Deregistration, so the FNE frees the WUID itself
        const RoamingMessage refused = fne.registerAt(SITE_1, ROAMER_X, POOL_START, RoamResult::MME_SU_REG_DISALLOWED);
        CHECK(refused.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        CHECK_FALSE(refused.hasWuid);
        uint32_t wuid = 0U;
        CHECK_FALSE(fne.service->systemWuid(ROAMER_X, wuid));
    }

    SECTION("reserved after the site link went down, freed when the hold passes") {
        ServingFne fne;
        REQUIRE(fne.registerAt(SITE_1, ROAMER_X, POOL_START).wuid == POOL_START);
        fne.service->clock(1000U);
        fne.service->linkDown(SITE_1);

        SUID owner;
        bool reserved = false;
        REQUIRE(fne.service->systemWuidOwner(POOL_START, owner, &reserved));
        CHECK(owner == ROAMER_X);
        CHECK(reserved);

        // within the hold nobody else takes it
        fne.service->clock(1000U + HOLD_MS - 1U);
        CHECK(fne.registerAt(SITE_2, ROAMER_Y, POOL_START, RoamResult::SUCCESS, true, 1000U + HOLD_MS - 1U).wuid == POOL_START + 1U);

        // past it the WUID is free again
        fne.service->clock(1000U + HOLD_MS);
        CHECK_FALSE(fne.service->systemWuidOwner(POOL_START, owner));
        CHECK(fne.registerAt(SITE_2, ROAMER_Z, POOL_START, RoamResult::SUCCESS, true, 1000U + HOLD_MS).wuid == POOL_START);
    }

    SECTION("served behind a site that assigns its own WUIDs") {
        ServingFne fne;
        REQUIRE(fne.registerAt(SITE_1, ROAMER_X, POOL_START).wuid == POOL_START);

        const RoamingMessage old = fne.registerAt(SITE_OLD, ROAMER_X, 0U, RoamResult::SUCCESS, false);
        CHECK(old.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        CHECK_FALSE(old.hasWuid);
        uint32_t wuid = 0U;
        CHECK_FALSE(fne.service->systemWuid(ROAMER_X, wuid));
    }
}

TEST_CASE("P25 roaming system WUIDs: an exhausted pool answers the success without a WUID", "[p25][fne][roaming][wuid]")
{
    ServingFne fne;
    CHECK(fne.registerAt(SITE_1, ROAMER_X, 0U).wuid == POOL_START);
    CHECK(fne.registerAt(SITE_1, ROAMER_Y, 0U).wuid == POOL_START + 1U);
    CHECK(fne.registerAt(SITE_2, ROAMER_Z, 0U).wuid == POOL_START + 2U);
    CHECK(fne.registerAt(SITE_2, ROAMER_W, 0U).wuid == POOL_END);

    // the site answers the unit as before for an exhausted pool (REG_DENY) and deregisters it from the home
    const RoamingMessage full = fne.registerAt(SITE_1, ROAMER_V, POOL_START);
    REQUIRE(full.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP);
    CHECK(full.result == RoamResult::SUCCESS);
    REQUIRE(full.hasWuid);
    CHECK(full.wuid == 0U);
    CHECK(fne.service->systemWuidCount() == 4U);
    uint32_t wuid = 0U;
    CHECK_FALSE(fne.service->systemWuid(ROAMER_V, wuid));

    const SentMessage* sent = fne.last(SITE_1, NET_SUBFUNC::ROAM_SERVING_REG_RSP);
    REQUIRE(sent != nullptr);
    CHECK(sent->data.size() == MSG_ROAM_SERVING_REG_RSP_WUID_LEN);
}

TEST_CASE("P25 roaming system WUIDs: an FNE restart learns the WUIDs again from the sites' resynchronisation", "[p25][fne][roaming][wuid]")
{
    ServingFne fne;
    REQUIRE(fne.registerAt(SITE_1, ROAMER_X, 0U).wuid == POOL_START);
    REQUIRE(fne.registerAt(SITE_2, ROAMER_Y, 0U).wuid == POOL_START + 1U);
    REQUIRE(fne.registerAt(SITE_2, ROAMER_Z, 0U).wuid == POOL_START + 2U);

    // the FNE restarts with nothing; each site sends its roamers again, as Not Confirmed, with the WUID it holds
    fne.restart();
    CHECK(fne.service->systemWuidCount() == 0U);
    CHECK(fne.registerAt(SITE_2, ROAMER_Z, POOL_START + 2U, RoamResult::SUCCESS, true, 0U, RoamPresence::NOT_CONFIRMED).wuid ==
        POOL_START + 2U);
    CHECK(fne.registerAt(SITE_1, ROAMER_X, POOL_START, RoamResult::SUCCESS, true, 0U, RoamPresence::NOT_CONFIRMED).wuid == POOL_START);
    CHECK(fne.registerAt(SITE_2, ROAMER_Y, POOL_START + 1U, RoamResult::SUCCESS, true, 0U, RoamPresence::NOT_CONFIRMED).wuid ==
        POOL_START + 1U);

    // a site still holding a WUID another unit took in the meantime is given another one (the site then re-keys)
    const RoamingMessage clash = fne.registerAt(SITE_1, ROAMER_W, POOL_START + 1U, RoamResult::SUCCESS, true, 0U,
        RoamPresence::NOT_CONFIRMED);
    REQUIRE(clash.hasWuid);
    CHECK(clash.wuid == POOL_END);

    std::set<uint32_t> distinct;
    for (const SUID& suid : { ROAMER_X, ROAMER_Y, ROAMER_Z, ROAMER_W }) {
        uint32_t wuid = 0U;
        REQUIRE(fne.service->systemWuid(suid, wuid));
        distinct.insert(wuid);
    }
    CHECK(distinct.size() == 4U);
}

TEST_CASE("P25 roaming system WUIDs: a site that logs in again finds its roamers' WUIDs reserved", "[p25][fne][roaming][wuid]")
{
    ServingFne fne;
    REQUIRE(fne.registerAt(SITE_1, ROAMER_X, 0U).wuid == POOL_START);

    // a restarted site host has lost its roamers; the unit registers again and gets the same WUID back
    fne.service->linkUp(SITE_1, true, false, WACN, SYS_SERVING, true, ROAM_VERSION, true);
    SUID owner;
    bool reserved = false;
    REQUIRE(fne.service->systemWuidOwner(POOL_START, owner, &reserved));
    CHECK(reserved);
    CHECK(fne.registerAt(SITE_2, ROAMER_Y, POOL_START).wuid == POOL_START + 1U);

    const RoamingMessage again = fne.registerAt(SITE_1, ROAMER_X, POOL_START + 1U);
    CHECK(again.wuid == POOL_START);
    REQUIRE(fne.service->systemWuidOwner(POOL_START, owner, &reserved));
    CHECK_FALSE(reserved);
}

TEST_CASE("P25 roaming system WUIDs: a link without system WUIDs is unchanged", "[p25][fne][roaming][wuid]")
{
    SECTION("a site that assigns its own WUIDs gets the 21 octet answer") {
        ServingFne fne;
        CHECK_FALSE(fne.service->linkSystemWuid(SITE_OLD));
        const RoamingMessage rsp = fne.registerAt(SITE_OLD, ROAMER_X, 0U, RoamResult::SUCCESS, false);
        REQUIRE(rsp.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        CHECK_FALSE(rsp.hasWuid);
        const SentMessage* sent = fne.last(SITE_OLD, NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        REQUIRE(sent != nullptr);
        CHECK(sent->data.size() == MSG_ROAM_SERVING_REG_RSP_LEN);
        CHECK(fne.service->systemWuidCount() == 0U);
    }

    SECTION("an FNE without a pool negotiates no system WUIDs") {
        ServingFne fne(0U, 0U);
        CHECK_FALSE(fne.service->linkSystemWuid(SITE_1));
        const RoamingMessage rsp = fne.registerAt(SITE_1, ROAMER_X, 0U, RoamResult::SUCCESS, false);
        REQUIRE(rsp.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        CHECK_FALSE(rsp.hasWuid);
    }

    SECTION("an FNE link never negotiates system WUIDs") {
        ServingFne fne;
        CHECK_FALSE(fne.service->linkSystemWuid(HOME_FNE));
    }
}

namespace {
    /**
     * @brief Sends a WUID binding query from a link and decodes the answer sent back to it.
     * @param fne Serving FNE.
     * @param from Link the query arrives on.
     * @param wuid WUID asked about.
     * @param[out] answer Answer sent back (valid when the function returns true).
     * @returns bool True if an answer was sent back to the link; otherwise, false.
     */
    bool queryWuid(ServingFne& fne, const P25RoamingLink& from, uint32_t wuid, RoamingMessage& answer)
    {
        RoamingMessage query;
        query.subFunc = NET_SUBFUNC::ROAM_HOST_WUID_QUERY;
        query.txnId = ++fne.txnId;
        query.wuid = wuid;

        const size_t before = fne.host.sent.size();
        fne.deliver(from, query);
        for (size_t i = before; i < fne.host.sent.size(); i++) {
            const SentMessage& sent = fne.host.sent[i];
            if (sent.link == from && sent.subFunc == NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP) {
                REQUIRE(P25Roaming::decode(sent.subFunc, sent.data.data(), (uint32_t)sent.data.size(), answer) == RoamDecode::OK);
                CHECK(answer.txnId == query.txnId);
                CHECK(answer.wuid == wuid);
                return true;
            }
        }

        return false;
    }
} // namespace

TEST_CASE("P25 roaming system WUIDs: a site asks which roamer a WUID names", "[p25][fne][roaming][wuid][locreg]")
{
    ServingFne fne;
    REQUIRE(fne.registerAt(SITE_1, ROAMER_X, 0U).wuid == POOL_START);

    SECTION("another site of the system learns the roamer, and nothing changes") {
        RoamingMessage answer;
        REQUIRE(queryWuid(fne, SITE_2, POOL_START, answer));
        CHECK(answer.result == RoamResult::SUCCESS);
        CHECK(answer.suid == ROAMER_X);
        CHECK(answer.sgid.groupId == 0U);

        P25RoamingService::ServingRecord record;
        REQUIRE(fne.service->servingRecord(ROAMER_X, record));
        CHECK(record.link == SITE_1);
        CHECK(fne.service->systemWuidCount() == 1U);
    }

    SECTION("the group homed elsewhere the roamer holds at its site comes with it") {
        RoamingMessage report;
        report.subFunc = NET_SUBFUNC::ROAM_HOST_GRP_AFFIL;
        report.txnId = 0x5001U;
        report.sgid = { WACN, SYS_HOME, 0x0FA1U };
        report.suid = ROAMER_X;
        fne.deliver(SITE_1, report);

        RoamingMessage answer;
        REQUIRE(queryWuid(fne, SITE_2, POOL_START, answer));
        CHECK(answer.result == RoamResult::SUCCESS);
        CHECK(answer.sgid == report.sgid);
    }

    SECTION("a reserved WUID still names its roamer") {
        fne.service->linkDown(SITE_1);
        RoamingMessage answer;
        REQUIRE(queryWuid(fne, SITE_2, POOL_START, answer));
        CHECK(answer.result == RoamResult::SUCCESS);
        CHECK(answer.suid == ROAMER_X);
    }

    SECTION("a WUID assigned to no roamer names nobody") {
        RoamingMessage answer;
        REQUIRE(queryWuid(fne, SITE_2, POOL_START + 1U, answer));
        CHECK(answer.result == RoamResult::MME_SU_UNKNOWN);
        CHECK(answer.suid.unitId == 0U);
    }

    SECTION("a site that assigns its own WUIDs is told nothing") {
        RoamingMessage answer;
        REQUIRE(queryWuid(fne, SITE_OLD, POOL_START, answer));
        CHECK(answer.result == RoamResult::MME_SU_UNKNOWN);
    }

    SECTION("a site host presenting another system is told nothing") {
        const P25RoamingLink foreign = { 1004U, false };
        fne.service->linkUp(foreign, true, false, WACN, SYS_HOME, true, ROAM_VERSION, true);
        RoamingMessage answer;
        REQUIRE(queryWuid(fne, foreign, POOL_START, answer));
        CHECK(answer.result == RoamResult::MME_SU_UNKNOWN);
        CHECK(answer.suid.unitId == 0U);
    }

    SECTION("an FNE link never carries the query, nor does an answer travel toward the FNE") {
        RoamingMessage answer;
        CHECK_FALSE(queryWuid(fne, HOME_FNE, POOL_START, answer));

        RoamingMessage stray;
        stray.subFunc = NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP;
        stray.txnId = 0x6001U;
        stray.wuid = POOL_START;
        stray.result = RoamResult::MME_SU_UNKNOWN;
        const size_t before = fne.host.sent.size();
        fne.deliver(SITE_2, stray);
        CHECK(fne.host.sent.size() == before);
        CHECK(fne.service->systemWuidCount() == 1U);
    }
}

TEST_CASE("P25 roaming system WUIDs: a site that no longer registers a roamer frees its WUID", "[p25][fne][roaming][wuid]")
{
    ServingFne fne;
    REQUIRE(fne.registerAt(SITE_1, ROAMER_X, 0U).wuid == POOL_START);

    SECTION("only the site holding the WUID frees it") {
        CHECK_FALSE(fne.service->releaseSystemWuid(SITE_2, ROAMER_X));
        CHECK(fne.service->systemWuidCount() == 1U);
        CHECK(fne.service->releaseSystemWuid(SITE_1, ROAMER_X));
        CHECK(fne.service->systemWuidCount() == 0U);
        CHECK_FALSE(fne.service->releaseSystemWuid(SITE_1, ROAMER_X));
    }

    SECTION("a WUID reserved for a site that logged in again") {
        fne.service->linkUp(SITE_1, true, false, WACN, SYS_SERVING, true, ROAM_VERSION, true);
        CHECK(fne.service->releaseSystemWuid(SITE_1, ROAMER_X));
        SUID owner;
        CHECK_FALSE(fne.service->systemWuidOwner(POOL_START, owner));
    }

    SECTION("after the roamer moved, the site it left frees nothing") {
        REQUIRE(fne.registerAt(SITE_2, ROAMER_X, 0U).wuid == POOL_START);
        CHECK_FALSE(fne.service->releaseSystemWuid(SITE_1, ROAMER_X));
        uint32_t wuid = 0U;
        CHECK(fne.service->systemWuid(ROAMER_X, wuid));
    }
}

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    const P25RoamingLink OTHER_FNE = { 3001U, false };                              // FNE of a third system
    const uint32_t SYS_OTHER = 0x922U;

    /**
     * @brief Decodes the last Serving Registration Response sent toward a link.
     * @param fne Serving FNE.
     * @param link Link.
     * @param[out] rsp Decoded response.
     * @returns bool True if one was sent; otherwise, false.
     */
    bool lastRegRsp(const ServingFne& fne, const P25RoamingLink& link, RoamingMessage& rsp)
    {
        const SentMessage* sent = fne.last(link, NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        if (sent == nullptr) {
            return false;
        }

        REQUIRE(P25Roaming::decode(sent->subFunc, sent->data.data(), (uint32_t)sent->data.size(), rsp) == RoamDecode::OK);
        return true;
    }
} // namespace

TEST_CASE("P25 roaming system WUIDs: a new roamer within the start-up hold-off is told to retry later and its home is not asked",
    "[p25][fne][roaming][wuid][holdoff]")
{
    SECTION("the answer is the DVM-local retry later result, in the 21 octet form") {
        ServingFne fne(POOL_START, POOL_END, false);
        fne.service->clock(0U);
        const uint32_t txn = fne.send(SITE_1, ROAMER_X, POOL_START, true, 1000U);

        CHECK(fne.last(HOME_FNE, NET_SUBFUNC::ROAM_SERVING_REG) == nullptr);
        const SentMessage* sent = fne.last(SITE_1, NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        REQUIRE(sent != nullptr);

        // version 1, hop count 8, txnId, SUID $DEE00.$911.$001234, result $E0, expires 0, access none, flags 0
        const std::vector<uint8_t> expected = { 0x01U, 0x08U, (uint8_t)(txn >> 24), (uint8_t)(txn >> 16), (uint8_t)(txn >> 8), (uint8_t)txn,
            0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x00U, 0x12U, 0x34U,
            0xE0U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U };
        CHECK(sent->data == expected);
        CHECK(RoamResult::DVM_RETRY_LATER == 0xE0U);

        CHECK(fne.service->systemWuidCount() == 0U);
        P25RoamingService::ServingRecord record;
        CHECK_FALSE(fne.service->servingRecord(ROAMER_X, record));

        // the host's retransmission of the same request gets the same answer, and still nothing goes toward the home
        RoamingMessage again;
        again.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        again.txnId = txn;
        again.suid = ROAMER_X;
        again.serving = SERVING_RFSS;
        again.presence = RoamPresence::CONFIRMED;
        again.hasWuid = true;
        again.wuid = POOL_START;
        const size_t before = fne.host.sent.size();
        fne.deliver(SITE_1, again, 2000U);
        REQUIRE(fne.host.sent.size() == before + 1U);
        CHECK(fne.host.sent.back().data == expected);
        CHECK(fne.last(HOME_FNE, NET_SUBFUNC::ROAM_SERVING_REG) == nullptr);
    }

    SECTION("it lasts 60 s from the service start; the SU's next request after it is assigned and accepted") {
        ServingFne fne(POOL_START, POOL_END, false);
        fne.service->clock(0U);

        fne.send(SITE_1, ROAMER_X, POOL_START, true, ROAM_WUID_STARTUP_HOLD_MS - 1U);
        RoamingMessage rsp;
        REQUIRE(lastRegRsp(fne, SITE_1, rsp));
        CHECK(rsp.result == RoamResult::DVM_RETRY_LATER);
        CHECK(fne.last(HOME_FNE, NET_SUBFUNC::ROAM_SERVING_REG) == nullptr);

        const RoamingMessage accepted = fne.registerAt(SITE_1, ROAMER_X, POOL_START, RoamResult::SUCCESS, true, ROAM_WUID_STARTUP_HOLD_MS);
        CHECK(accepted.result == RoamResult::SUCCESS);
        REQUIRE(accepted.hasWuid);
        CHECK(accepted.wuid == POOL_START);

        // once over it stays over, whatever time is seen next
        CHECK(fne.registerAt(SITE_2, ROAMER_Y, 0U, RoamResult::SUCCESS, true, 1000U).wuid == POOL_START + 1U);
    }

    SECTION("the hold-off ends on the clock alone") {
        ServingFne fne(POOL_START, POOL_END, false);
        fne.service->clock(0U);
        fne.service->clock(ROAM_WUID_STARTUP_HOLD_MS);
        CHECK(fne.registerAt(SITE_1, ROAMER_X, POOL_START, RoamResult::SUCCESS, true, ROAM_WUID_STARTUP_HOLD_MS).wuid == POOL_START);
    }

    SECTION("a wall clock stepped back ends it rather than stretching it") {
        ServingFne fne(POOL_START, POOL_END, false);
        fne.service->clock(5000U);
        CHECK(fne.registerAt(SITE_1, ROAMER_X, POOL_START, RoamResult::SUCCESS, true, 4999U).wuid == POOL_START);
    }

    SECTION("an FNE restart starts it again") {
        ServingFne fne;
        REQUIRE(fne.registerAt(SITE_1, ROAMER_X, 0U).wuid == POOL_START);
        fne.restart();
        fne.service->clock(0U);
        fne.send(SITE_2, ROAMER_Y, 0U, true, 1000U);
        RoamingMessage rsp;
        REQUIRE(lastRegRsp(fne, SITE_2, rsp));
        CHECK(rsp.result == RoamResult::DVM_RETRY_LATER);
    }
}

TEST_CASE("P25 roaming system WUIDs: a site's report of a roamer it holds teaches the FNE the WUID as it arrives", "[p25][fne][roaming][wuid][holdoff]")
{
    ServingFne fne(POOL_START, POOL_END, false);
    fne.service->clock(0U);

    SECTION("with the home unreachable, and a new roamer after the hold-off is given another WUID") {
        fne.service->linkDown(HOME_FNE);
        fne.send(SITE_2, ROAMER_Y, POOL_START, true, 1000U, RoamPresence::NOT_CONFIRMED);
        CHECK(fne.last(HOME_FNE, NET_SUBFUNC::ROAM_SERVING_REG) == nullptr);

        SUID owner;
        bool reserved = true;
        REQUIRE(fne.service->systemWuidOwner(POOL_START, owner, &reserved));
        CHECK(owner == ROAMER_Y);
        CHECK_FALSE(reserved);

        // a report naming a WUID another roamer holds, or one outside the pool, teaches nothing
        fne.send(SITE_1, ROAMER_Z, POOL_START, true, 1000U, RoamPresence::NOT_CONFIRMED);
        fne.send(SITE_1, ROAMER_W, POOL_END + 1U, true, 1000U, RoamPresence::NOT_CONFIRMED);
        uint32_t wuid = 0U;
        CHECK_FALSE(fne.service->systemWuid(ROAMER_Z, wuid));
        CHECK_FALSE(fne.service->systemWuid(ROAMER_W, wuid));
        CHECK(fne.service->systemWuidCount() == 1U);

        // the hold-off ends with the home still silent; the WUID stays with the roamer
        fne.service->clock(ROAM_WUID_STARTUP_HOLD_MS + ROAM_FNE_PENDING_TIMEOUT_MS);
        REQUIRE(fne.service->systemWuidOwner(POOL_START, owner));
        CHECK(owner == ROAMER_Y);

        fne.service->linkUp(HOME_FNE, true, true, WACN, SYS_HOME, true);
        const RoamingMessage x = fne.registerAt(SITE_1, ROAMER_X, POOL_START, RoamResult::SUCCESS, true,
            ROAM_WUID_STARTUP_HOLD_MS + ROAM_FNE_PENDING_TIMEOUT_MS);
        REQUIRE(x.hasWuid);
        CHECK(x.wuid == POOL_START + 1U);
    }

    SECTION("with the home reachable but silent, the WUID outlives the transaction") {
        fne.send(SITE_2, ROAMER_Y, POOL_START, true, 1000U, RoamPresence::NOT_CONFIRMED);
        CHECK(fne.last(HOME_FNE, NET_SUBFUNC::ROAM_SERVING_REG) != nullptr);
        fne.service->clock(1000U + ROAM_FNE_PENDING_TIMEOUT_MS);

        SUID owner;
        REQUIRE(fne.service->systemWuidOwner(POOL_START, owner));
        CHECK(owner == ROAMER_Y);
    }

    SECTION("the home's refusal releases it") {
        const RoamingMessage refused = fne.registerAt(SITE_2, ROAMER_Y, POOL_START, RoamResult::MME_SU_UNKNOWN, true, 1000U,
            RoamPresence::NOT_CONFIRMED);
        CHECK(refused.result == RoamResult::MME_SU_UNKNOWN);
        CHECK(fne.service->systemWuidCount() == 0U);
    }

    SECTION("the hold after its site's link goes down releases it") {
        fne.send(SITE_2, ROAMER_Y, POOL_START, true, 1000U, RoamPresence::NOT_CONFIRMED);
        fne.service->clock(2000U);
        fne.service->linkDown(SITE_2);
        SUID owner;
        bool reserved = false;
        REQUIRE(fne.service->systemWuidOwner(POOL_START, owner, &reserved));
        CHECK(reserved);
        fne.service->clock(2000U + HOLD_MS);
        CHECK(fne.service->systemWuidCount() == 0U);
    }

    SECTION("a site that does not take system WUIDs teaches nothing") {
        fne.send(SITE_OLD, ROAMER_Y, 0U, false, 1000U, RoamPresence::NOT_CONFIRMED);
        CHECK(fne.service->systemWuidCount() == 0U);
    }
}

TEST_CASE("P25 roaming system WUIDs: within the start-up hold-off a roamer that holds a WUID is served", "[p25][fne][roaming][wuid][holdoff]")
{
    ServingFne fne(POOL_START, POOL_END, false);
    fne.service->clock(0U);

    SECTION("a resynchronised roamer that moves to another site keeps its WUID") {
        REQUIRE(fne.registerAt(SITE_2, ROAMER_Y, POOL_START, RoamResult::SUCCESS, true, 1000U, RoamPresence::NOT_CONFIRMED).wuid ==
            POOL_START);
        const RoamingMessage moved = fne.registerAt(SITE_1, ROAMER_Y, POOL_START + 1U, RoamResult::SUCCESS, true, 2000U);
        CHECK(moved.result == RoamResult::SUCCESS);
        REQUIRE(moved.hasWuid);
        CHECK(moved.wuid == POOL_START);
    }

    SECTION("a WUID reserved for a site that logged in again counts as held") {
        fne.send(SITE_1, ROAMER_X, POOL_START, true, 1000U, RoamPresence::NOT_CONFIRMED);
        fne.service->linkUp(SITE_1, true, false, WACN, SYS_SERVING, true, ROAM_VERSION, true);
        CHECK(fne.registerAt(SITE_1, ROAMER_X, 0U, RoamResult::SUCCESS, true, 2000U).wuid == POOL_START);
    }

    SECTION("a site that assigns its own WUIDs is not held off") {
        const RoamingMessage rsp = fne.registerAt(SITE_OLD, ROAMER_X, 0U, RoamResult::SUCCESS, false, 1000U);
        CHECK(rsp.result == RoamResult::SUCCESS);
        CHECK_FALSE(rsp.hasWuid);
    }

    SECTION("a request relayed by another FNE is not held off") {
        fne.service->linkUp(OTHER_FNE, true, true, WACN, SYS_OTHER, true);
        RoamingMessage reg;
        reg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        reg.txnId = 0x7001U;
        reg.suid = ROAMER_X;
        reg.serving = { WACN, SYS_OTHER, 0x01U };
        reg.presence = RoamPresence::CONFIRMED;
        fne.deliver(OTHER_FNE, reg, 1000U);
        CHECK(fne.last(HOME_FNE, NET_SUBFUNC::ROAM_SERVING_REG) != nullptr);
        CHECK(fne.last(OTHER_FNE, NET_SUBFUNC::ROAM_SERVING_REG_RSP) == nullptr);
    }
}

TEST_CASE("P25 roaming system WUIDs: without a system WUID pool there is no start-up hold-off", "[p25][fne][roaming][wuid][holdoff]")
{
    ServingFne fne(0U, 0U, false);
    fne.service->clock(0U);
    CHECK_FALSE(fne.service->linkSystemWuid(SITE_1));

    const RoamingMessage rsp = fne.registerAt(SITE_1, ROAMER_X, 0U, RoamResult::SUCCESS, false, 1000U);
    CHECK(rsp.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP);
    CHECK(rsp.result == RoamResult::SUCCESS);
    CHECK(fne.service->systemWuidCount() == 0U);
}

TEST_CASE("P25 roaming system WUIDs: the retry later result never crosses an FNE link", "[p25][fne][roaming][wuid][holdoff]")
{
    ServingFne fne;

    SECTION("a home answering it is not relayed, and its real answer still is") {
        const uint32_t txn = fne.send(SITE_1, ROAMER_X, POOL_START);
        REQUIRE(fne.last(HOME_FNE, NET_SUBFUNC::ROAM_SERVING_REG) != nullptr);

        RoamingMessage relayed = fne.answer(SITE_1, ROAMER_X, txn, RoamResult::DVM_RETRY_LATER);
        CHECK(relayed.subFunc == 0U);
        CHECK(fne.last(SITE_1, NET_SUBFUNC::ROAM_SERVING_REG_RSP) == nullptr);
        CHECK(fne.service->systemWuidCount() == 0U);

        relayed = fne.answer(SITE_1, ROAMER_X, txn, RoamResult::SUCCESS);
        CHECK(relayed.result == RoamResult::SUCCESS);
        CHECK(relayed.wuid == POOL_START);
    }

    SECTION("a request from another FNE is relayed, so its answer is the home's") {
        fne.service->linkUp(OTHER_FNE, true, true, WACN, SYS_OTHER, true);
        RoamingMessage reg;
        reg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        reg.txnId = 0x7002U;
        reg.suid = ROAMER_X;
        reg.serving = { WACN, SYS_OTHER, 0x01U };
        reg.presence = RoamPresence::CONFIRMED;
        fne.deliver(OTHER_FNE, reg);
        REQUIRE(fne.last(HOME_FNE, NET_SUBFUNC::ROAM_SERVING_REG) != nullptr);

        // the home answering the DVM-local value reaches neither FNE link
        fne.answer(OTHER_FNE, ROAMER_X, reg.txnId, RoamResult::DVM_RETRY_LATER);
        CHECK(fne.last(OTHER_FNE, NET_SUBFUNC::ROAM_SERVING_REG_RSP) == nullptr);
    }
}
