// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "p25/RoamingLoopback.h"
#include "fne/network/issi/GatewayConfig.h"
#include "common/network/roaming/P25Roaming.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>

using namespace roamloop;
using namespace network::roaming;

// An ISSI gateway FNE logs in to its system's home FNE over its home link, as HostFNE sets the link up, offering its
//  system identity and the remote ISSI systems it serves. The home FNE admits it only when its peer list marks the
//  link as a gateway and every system offered is permitted.

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    const uint32_t WACN = 0xDEE00U;                                                 // the system both FNEs belong to
    const uint32_t SYS = 0x13BU;

    const uint32_t FNE_HOME_ID = 100000U;
    const uint16_t FNE_HOME_PORT = 62051U;
    const uint32_t FNE_GW_ID = 300000U;
    const uint16_t FNE_GW_PORT = 62061U;
    const uint32_t LINK_G_ID = 300001U;                                             // the gateway's home link
    const uint16_t LINK_G_PORT = 40031U;

    const uint32_t REMOTE_NET = 0xA4C21U;                                           // the remote ISSI system served
    const uint32_t REMOTE_SYS = 0x2F1U;

    const uint32_t HOME_UNIT = 0x0F4240U;                                           // a unit of the home system roaming in
                                                                                    //  the remote system

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief A home FNE and one ISSI gateway FNE of the same system, the gateway's home link logged in to the home FNE.
     */
    class GatewayAndHome {
    public:
        /**
         * @brief Initializes a new instance of the GatewayAndHome class and logs the gateway's home link in.
         * @param marked Flag indicating the home FNE's peer list marks the home link as an ISSI gateway of priority 1.
         * @param offered Remote system the gateway serves.
         */
        GatewayAndHome(bool marked, const RfssIdentity& offered) :
            fneHome("FNE-HOME", FNE_HOME_ID, FNE_HOME_PORT, WACN, SYS),
            fneGateway("FNE-GW", FNE_GW_ID, FNE_GW_PORT, WACN, SYS),
            linkG(new LoopbackPeerNetwork(FNE_HOME_PORT, LINK_G_ID)),
            fabric()
        {
            REQUIRE(fneHome.configLoaded);
            REQUIRE(fneGateway.configLoaded);
            REQUIRE(fneHome.loadRoamingConfig("p25RoamingIssiGatewaySystems:\n  - netId: \"A4C21\"\n    sysId: \"2F1\"\n"));

            lookups::PeerId entry(LINK_G_ID, "ISGW 1", "", false);
            if (marked) {
                entry.issiGateway(true);
                entry.issiGatewayPriority(1U);
            }
            fneHome.peers.addEntry(LINK_G_ID, entry);

            network::issi::GatewayConfig gatewayConfig;
            REQUIRE(gatewayConfig.set(LINK_G_ID, { offered }, fneGateway.traffic.p25RoamingConfig()) ==
                network::issi::GatewayConfigLoad::OK);
            fneGateway.traffic.setIssiGatewayConfig(gatewayConfig);

            // the home link offers the system identity with unit call control and the remote systems served, as
            //  HostFNE::createPeerNetworks() sets it up
            linkG->setMetadata("FNE-GW", 0U, 0U, 0.0F, 0.0F, 0U, 0U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS, 1U, 1U);
            linkG->setLookups(&fneGateway.radios, &fneGateway.talkgroups);
            linkG->setPeerLookups(&fneGateway.peers);
            linkG->setMasterPeerId(FNE_GW_ID);
            linkG->setP25RoamingIdentity(WACN, SYS, 0U);
            linkG->setP25RoamingUnitCall(true);
            linkG->setP25RoamingIssiGateway(gatewayConfig.systems());
            fneGateway.upstream.push_back(linkG);
            FNETestHooks::attachUpstreamPeer(fneGateway.traffic, LINK_G_ID, linkG);

            fabric.addFNE(&fneHome);
            fabric.addFNE(&fneGateway);
            fabric.addLink(linkG, LINK_G_PORT);

            linkG->startLogin();
            REQUIRE(fabric.pump());
            REQUIRE(linkG->getStatus() == network::NET_STAT_RUNNING);
            FNETestHooks::updateUpstreamRoamingLinks(fneGateway.traffic);
        }

        /**
         * @brief Gets whether the home FNE holds the home link in its gateway set.
         * @returns bool True if the arbiter admitted LINK_G_ID; otherwise, false.
         */
        bool homeAdmitted()
        {
            for (const network::IssiGatewayState& gateway : fneHome.traffic.issiGateways().gateways()) {
                if (gateway.peerId == LINK_G_ID) {
                    return true;
                }
            }

            return false;
        }

        LoopbackFNE fneHome;                        //!< The system's home FNE.
        LoopbackFNE fneGateway;                     //!< The ISSI gateway FNE.
        LoopbackPeerNetwork* linkG;                 //!< The gateway's home link (owned by fneGateway).
        LoopbackFabric fabric;                      //!< Frame fabric.
    };
} // namespace

TEST_CASE("ISSI gateway FNE logs in to its home FNE as a gateway and is admitted", "[p25][fne][roaming][loopback][isgw]")
{
    GatewayAndHome world(true, RfssIdentity{ REMOTE_NET, REMOTE_SYS, 0U });

    // the RPTC ACK answers roaming capable with CONFIG_ACK_ISGW
    CHECK(world.linkG->isP25RoamingIssiGatewayOffered());
    CHECK(world.linkG->isP25RoamingActive());
    CHECK(world.linkG->isMasterP25IssiGateway());
    CHECK(world.linkG->getMasterP25NetId() == WACN);
    CHECK(world.linkG->getMasterP25SysId() == SYS);

    // the home FNE holds it in its gateway set with the priority and system it offered
    const std::vector<network::IssiGatewayState> gateways = world.fneHome.traffic.issiGateways().gateways();
    REQUIRE(gateways.size() == 1U);
    CHECK(gateways[0U].peerId == LINK_G_ID);
    CHECK(gateways[0U].priority == 1U);
    REQUIRE(gateways[0U].systems.size() == 1U);
    CHECK(gateways[0U].systems[0U].netId == REMOTE_NET);
    CHECK(gateways[0U].systems[0U].sysId == REMOTE_SYS);

    // the home link is no roaming link of either FNE: the home carries the gateway only on its ISSI gateway links, and
    //  the gateway FNE never raises its home link in its own mobility service
    network::P25RoamingLink homeSide;
    homeSide.peerId = LINK_G_ID;
    CHECK_FALSE(world.fneHome.traffic.roaming()->isLinkCapable(homeSide));
    network::P25RoamingLink gatewaySide;
    gatewaySide.peerId = LINK_G_ID;
    gatewaySide.upstream = true;
    CHECK_FALSE(world.fneGateway.traffic.roaming()->isLinkCapable(gatewaySide));
}

TEST_CASE("ISSI gateway FNE is refused by a home FNE whose peer list does not mark it", "[p25][fne][roaming][loopback][isgw]")
{
    GatewayAndHome world(false, RfssIdentity{ REMOTE_NET, REMOTE_SYS, 0U });

    // the login completes with the 1 byte ACK a peer without roaming gets
    CHECK_FALSE(world.linkG->isP25RoamingActive());
    CHECK_FALSE(world.linkG->isMasterP25IssiGateway());
    CHECK_FALSE(world.homeAdmitted());
}

TEST_CASE("ISSI gateway FNE is refused by a home FNE that does not permit a system it serves", "[p25][fne][roaming][loopback][isgw]")
{
    GatewayAndHome world(true, RfssIdentity{ REMOTE_NET, REMOTE_SYS + 1U, 0U });

    CHECK_FALSE(world.linkG->isP25RoamingActive());
    CHECK_FALSE(world.linkG->isMasterP25IssiGateway());
    CHECK_FALSE(world.homeAdmitted());
}

TEST_CASE("ISSI gateway FNE takes the active role from its home FNE and gives it up when its home link is lost", "[p25][fne][roaming][loopback][isgw]")
{
    GatewayAndHome world(true, RfssIdentity{ REMOTE_NET, REMOTE_SYS, 0U });
    const network::issi::RoleClient& client = world.fneGateway.traffic.issiRoleClient();
    CHECK_FALSE(client.active());

    // the gateway reports itself ready at login; the home, with no active gateway, elects it at once, and the gateway
    //  confirms the role it was given
    FNETestHooks::syncIssiGatewayHome(world.fneGateway.traffic);
    CHECK(client.linked());
    REQUIRE(world.fabric.pump());
    const uint32_t epoch = world.fneHome.traffic.issiGateways().epoch();
    CHECK(world.fneHome.traffic.issiGateways().activeGateway() == LINK_G_ID);
    CHECK(client.active());
    CHECK(client.holds(epoch));

    SECTION("Home_Link_Lost") {
        // the gateway stops serving as soon as it sees the link down, before the home times the link out
        world.linkG->enable(false);
        FNETestHooks::syncIssiGatewayHome(world.fneGateway.traffic);
        CHECK_FALSE(client.active());
        CHECK_FALSE(client.holds(epoch));
        CHECK_FALSE(client.linked());

        // up again, it reports standby as at a new login; the home, which never saw the link go, gives it the active
        //  role again at the same epoch
        world.linkG->enable(true);
        FNETestHooks::syncIssiGatewayHome(world.fneGateway.traffic);
        REQUIRE(world.fabric.pump());
        const uint64_t now = (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        FNETestHooks::issiGatewayClock(world.fneHome.traffic, now + network::ROAM_ISSI_GATEWAY_ROLE_RETRY_MS);
        REQUIRE(world.fabric.pump());
        CHECK(world.fneHome.traffic.issiGateways().epoch() == epoch);
        CHECK(client.holds(epoch));
    }

    SECTION("Forced_Switch_Without_Another_Ready_Gateway_Keeps_The_Role") {
        // an operator forces a switch with no other gateway ready: the home refuses, and the gateway keeps its role
        const uint64_t now = (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        CHECK_FALSE(world.fneHome.traffic.issiGateways().forceSwitch(0U, now));
        FNETestHooks::issiGatewayClock(world.fneHome.traffic, now);
        REQUIRE(world.fabric.pump());
        CHECK(client.holds(epoch));
    }
}

TEST_CASE("ISSI gateway FNE and its home FNE exchange envelopes at the current epoch", "[p25][fne][roaming][loopback][isgw]")
{
    GatewayAndHome world(true, RfssIdentity{ REMOTE_NET, REMOTE_SYS, 0U });
    world.fneHome.radios.addEntry(HOME_UNIT, true, "home roamer");

    std::vector<IsgwEnvelope> received;
    world.fneGateway.traffic.setIssiGatewayHomeHandler([&received](const IsgwEnvelope& envelope) {
        received.push_back(envelope);
    });

    const network::issi::RoleClient& client = world.fneGateway.traffic.issiRoleClient();
    FNETestHooks::syncIssiGatewayHome(world.fneGateway.traffic);
    REQUIRE(world.fabric.pump());
    const uint32_t epoch = world.fneHome.traffic.issiGateways().epoch();
    REQUIRE(client.holds(epoch));

    // a home unit registers in the remote system, whose serving RFSS registers it with this system's home
    RoamingMessage reg;
    reg.subFunc = network::NET_SUBFUNC::ROAM_SERVING_REG;
    reg.txnId = 0x5EED0001U;
    reg.suid = SUID{ WACN, SYS, HOME_UNIT };
    reg.serving = RfssIdentity{ REMOTE_NET, REMOTE_SYS, 0x01U };
    reg.presence = RoamPresence::CONFIRMED;
    uint8_t buffer[ROAM_ISGW_INNER_MAX_LEN];
    const uint32_t length = P25Roaming::encode(reg, buffer, sizeof(buffer));
    REQUIRE(length > 0U);

    SECTION("Registration_Answered_Through_The_Gateway") {
        REQUIRE(world.fneGateway.traffic.writeIssiGatewayHome(REMOTE_NET, REMOTE_SYS, reg.subFunc, buffer, length));
        REQUIRE(world.fabric.pump());

        // the home answers in an envelope at the same epoch, for the remote system the registration came from
        REQUIRE(received.size() == 1U);
        CHECK(received[0U].epoch == epoch);
        CHECK(received[0U].netId == REMOTE_NET);
        CHECK(received[0U].sysId == REMOTE_SYS);
        CHECK(received[0U].subFunc == network::NET_SUBFUNC::ROAM_SERVING_REG_RSP);

        RoamingMessage answer;
        REQUIRE(P25Roaming::decode(received[0U].subFunc, received[0U].message.data(), (uint32_t)received[0U].message.size(),
            answer) == RoamDecode::OK);
        CHECK(answer.txnId == reg.txnId);
        CHECK(answer.suid.unitId == HOME_UNIT);
        CHECK(answer.result == RoamResult::SUCCESS);
    }

    SECTION("Nothing_Sent_For_A_System_Not_Served_Or_Without_The_Active_Role") {
        CHECK_FALSE(world.fneGateway.traffic.writeIssiGatewayHome(REMOTE_NET, REMOTE_SYS + 1U, reg.subFunc, buffer, length));
        CHECK_FALSE(world.fneGateway.traffic.writeIssiGatewayHome(REMOTE_NET, REMOTE_SYS, network::NET_SUBFUNC::ROAM_ISGW_STATUS,
            buffer, length));

        world.linkG->enable(false);
        FNETestHooks::syncIssiGatewayHome(world.fneGateway.traffic);
        CHECK_FALSE(world.fneGateway.traffic.writeIssiGatewayHome(REMOTE_NET, REMOTE_SYS, reg.subFunc, buffer, length));
        CHECK(received.empty());
    }

    SECTION("Home_Envelopes_Fenced_To_The_Epoch_Held") {
        auto deliver = [&](uint32_t envelopeEpoch, uint32_t sysId) {
            IsgwEnvelope envelope;
            envelope.epoch = envelopeEpoch;
            envelope.netId = REMOTE_NET;
            envelope.sysId = sysId;
            envelope.subFunc = reg.subFunc;
            envelope.message.assign(buffer, buffer + length);

            uint8_t encoded[MSG_ROAM_ISGW_ENVELOPE_MAX_LEN];
            const uint32_t encodedLen = P25Roaming::encodeIsgwEnvelope(1U, envelope, encoded, sizeof(encoded));
            REQUIRE(encodedLen > 0U);
            world.fneGateway.traffic.processUpstreamRoaming(LINK_G_ID, network::NET_SUBFUNC::ROAM_ISGW_ENVELOPE, encoded, encodedLen);
        };

        // an envelope of an earlier or a later epoch, or for a system the gateway does not serve, is dropped
        deliver(epoch - 1U, REMOTE_SYS);
        deliver(epoch + 1U, REMOTE_SYS);
        deliver(epoch, REMOTE_SYS + 1U);
        CHECK(received.empty());

        deliver(epoch, REMOTE_SYS);
        REQUIRE(received.size() == 1U);
        CHECK(received[0U].subFunc == reg.subFunc);
        CHECK(received[0U].message.size() == length);

        // after the link is lost, nothing is taken at the epoch it held
        world.linkG->enable(false);
        FNETestHooks::syncIssiGatewayHome(world.fneGateway.traffic);
        deliver(epoch, REMOTE_SYS);
        CHECK(received.size() == 1U);
    }
}
