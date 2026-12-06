// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 */
#include "p25/RoamingLoopback.h"
#include "p25/RoamingLoopbackAir.h"
#include "common/network/roaming/P25Roaming.h"
#include "host/network/RPCDefines.h"

#include <catch2/catch_test_macros.hpp>

using namespace roamloop;
using namespace roamloop::air;
using namespace network::roaming;

// A DVM trunked site is either a dedicated control channel host with separate voice channel hosts (see
//  RoamingVoiceChannelLoopback_Tests.cpp) or one host with the control channel enabled but not dedicated: that host
//  is grant authoritative, grants its own channel and carries the voice itself, between control channel broadcasts.
//  These tests run the roaming scenarios of the voice channel loopback end to end on such single host sites, at the
//  roamer's serving system, at its home and with the other system a control channel plus voice channel site. Every
//  host runs on its own real network stack and every FNE is a real one; the single host is configured as setOptions()
//  leaves it (control enable on, dedicated off, its voice channel list naming only its own channel).

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    const uint32_t WACN = 0xDEE00U;                                                 // system A's WACN (and B's unless given)
    const uint32_t WACN_X = 0xA4321U;                                               // system B's WACN in a world of two WACNs
    const uint32_t WACN_Y = 0xB5432U;                                               // system C's WACN in a world of three WACNs
    const uint32_t SYS_A = 0x13BU;                                                  // serving system of the roamer
    const uint32_t SYS_B = 0x911U;                                                  // home system of the roamer
    const uint32_t SYS_C = 0x522U;                                                  // home system of a third roamer

    const uint32_t FNE_A_ID = 100000U;
    const uint16_t FNE_A_PORT = 62031U;
    const uint32_t FNE_B_ID = 200000U;
    const uint16_t FNE_B_PORT = 62041U;
    const uint32_t LINK_B_ID = 200001U;                                             // FNE B's upstream link to FNE A
    const uint16_t LINK_B_PORT = 40021U;
    const uint32_t FNE_C_ID = 300000U;
    const uint16_t FNE_C_PORT = 62051U;
    const uint32_t LINK_C_ID = 300001U;                                             // FNE C's upstream link to FNE A
    const uint16_t LINK_C_PORT = 40031U;

    const uint32_t HOST_A1_ID = 1001U;                                              // system A single host or control channel host
    const uint16_t HOST_A1_PORT = 40001U;
    const uint16_t HOST_A1_RPC = RPC_PORT_BASE + 0U;
    const uint32_t HOST_A2_ID = 1002U;                                              // system A voice channel host
    const uint16_t HOST_A2_PORT = 40002U;
    const uint16_t HOST_A2_RPC = RPC_PORT_BASE + 1U;
    const uint32_t HOST_B1_ID = 2001U;                                              // system B single host or control channel host
    const uint16_t HOST_B1_PORT = 40011U;
    const uint16_t HOST_B1_RPC = RPC_PORT_BASE + 10U;
    const uint32_t HOST_B2_ID = 2002U;                                              // system B voice channel host
    const uint16_t HOST_B2_PORT = 40012U;
    const uint16_t HOST_B2_RPC = RPC_PORT_BASE + 11U;

    const uint32_t CONTROL_CH_NO = 1U;                                              // channel of a single host or a control channel
    const uint32_t VOICE_CH_NO = 2U;                                                // channel of every voice channel host
    const uint32_t CH_ID = 1U;                                                      // channel identifier of both

    const uint32_t ROAMER = 0x001234U;                                              // homed in B, roams to A
    const uint32_t ROAMER_2 = 0x001235U;                                            // homed in B, roams to A and stays there
    const uint32_t HOME_UNIT_B = 0x002001U;                                         // homed in B, stays in B
    const uint32_t OWN_A = 0x003001U;                                               // homed in A, stays in A
    const uint32_t ROAMER_C = 0x004567U;                                            // homed in C, roams to A
    const uint32_t GROUP_B = 0x0FA1U;                                               // group homed in B
    const uint32_t WGID_A = 600U;                                                   // talkgroup serving GROUP_B at A
    const uint32_t GROUP_B2 = 0x0FA2U;                                              // second group homed in B (never confirmed)
    const uint32_t WGID_A2 = 650U;                                                  // talkgroup serving GROUP_B2 at A
    const uint32_t BUSY_UNIT_B = 0x002002U;                                         // homed in B, holds its site's channel with a call
    const uint32_t BUSY_GROUP_B = 0x0FB0U;                                          // group of that call

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief The site shape of each of the two systems a test runs on.
     * @ingroup host_p25
     */
    struct Shapes {
        bool singleA;                               //!< Flag indicating system A's site is one host carrying control and voice.
        bool singleB;                               //!< Flag indicating system B's site is one host carrying control and voice.
        uint32_t netB;                              //!< WACN ID of system B (system A's WACN unless the world spans two WACNs).
        const char* name;                           //!< Section name.
    };

    /** @brief The worlds every test runs on: both sites single hosts, and each with a control and voice channel site, with
     *  system B on system A's WACN and on another one. */
    const Shapes WORLDS[] = {
        { true, true, WACN, "single host sites in both systems" },
        { true, false, WACN, "single host serving site, control and voice channel home site" },
        { false, true, WACN, "control and voice channel serving site, single host home site" },
        { true, true, WACN_X, "single host sites in two WACNs" },
        { true, false, WACN_X, "single host serving site, control and voice channel home site in two WACNs" },
        { false, true, WACN_X, "control and voice channel serving site, single host home site in two WACNs" },
    };

    /** @brief The worlds the confirmed group call tests run on: all four combinations of site shape, on one WACN and on two. */
    const Shapes CONFIRMED_WORLDS[] = {
        { true, true, WACN, "single host sites in both systems" },
        { true, false, WACN, "single host serving site, control and voice channel home site" },
        { false, true, WACN, "control and voice channel serving site, single host home site" },
        { false, false, WACN, "control and voice channel sites in both systems" },
        { true, true, WACN_X, "single host sites in two WACNs" },
        { false, false, WACN_X, "control and voice channel sites in two WACNs" },
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Two P25 systems, on one WACN or on two (optionally a third, on system A's WACN), each site either one host carrying control and voice
     *  or a dedicated control channel host plus a voice channel host, behind its own real FNE; the home system's FNE
     *  (and the third system's) is linked upstream to the serving system's FNE as a neighbour.
     */
    class SiteSystems {
    public:
        /**
         * @brief Initializes a new instance of the SiteSystems class and logs every endpoint in.
         * @param singleA Flag indicating system A's site is a single host.
         * @param singleB Flag indicating system B's site is a single host.
         * @param thirdSystem Flag indicating system C (home of ROAMER_C, without a site) is added.
         * @param netIdB WACN ID of system B (system A's WACN unless the world spans two WACNs).
         * @param netIdC WACN ID of system C (system A's WACN unless the world spans three WACNs).
         */
        SiteSystems(bool singleA, bool singleB, bool thirdSystem = false, uint32_t netIdB = WACN, uint32_t netIdC = WACN) :
            netB(netIdB),
            netC(netIdC),
            fneA("FNE-A", FNE_A_ID, FNE_A_PORT, WACN, SYS_A),
            fneB("FNE-B", FNE_B_ID, FNE_B_PORT, netIdB, SYS_B),
            fneC(thirdSystem ? new LoopbackFNE("FNE-C", FNE_C_ID, FNE_C_PORT, netIdC, SYS_C) : nullptr),
            hostA1(new LoopbackHost("HOST-A1", HOST_A1_ID, HOST_A1_PORT, FNE_A_PORT,
                p25::SiteData(WACN, SYS_A, 1U, 1U, 1U, CH_ID, CONTROL_CH_NO, 0x00U, 0), HOST_A1_RPC, false)),
            hostA2(singleA ? nullptr : new LoopbackHost("HOST-A2", HOST_A2_ID, HOST_A2_PORT, FNE_A_PORT,
                p25::SiteData(WACN, SYS_A, 1U, 1U, 1U, CH_ID, VOICE_CH_NO, 0x00U, 0), HOST_A2_RPC, true)),
            hostB1(new LoopbackHost("HOST-B1", HOST_B1_ID, HOST_B1_PORT, FNE_B_PORT,
                p25::SiteData(netIdB, SYS_B, 1U, 1U, 1U, CH_ID, CONTROL_CH_NO, 0x00U, 0), HOST_B1_RPC, false)),
            hostB2(singleB ? nullptr : new LoopbackHost("HOST-B2", HOST_B2_ID, HOST_B2_PORT, FNE_B_PORT,
                p25::SiteData(netIdB, SYS_B, 1U, 1U, 1U, CH_ID, VOICE_CH_NO, 0x00U, 0), HOST_B2_RPC, true)),
            linkB(new LoopbackPeerNetwork(FNE_A_PORT, LINK_B_ID)),
            linkC(thirdSystem ? new LoopbackPeerNetwork(FNE_A_PORT, LINK_C_ID) : nullptr),
            fabric()
        {
            REQUIRE(fneA.configLoaded);
            REQUIRE(fneB.configLoaded);

            attachLink(fneB, linkB, LINK_B_ID, LINK_B_PORT, netB, SYS_B, "FNE-B");
            fabric.addFNE(&fneA);
            fabric.addFNE(&fneB);
            if (fneC != nullptr) {
                REQUIRE(fneC->configLoaded);
                attachLink(*fneC, linkC, LINK_C_ID, LINK_C_PORT, netC, SYS_C, "FNE-C");
                fabric.addFNE(fneC.get());
                fneC->radios.addEntry(ROAMER_C, true, "roamer of C");
                FNETestHooks::setHostP25Enabled(fneC->traffic, true);
            }

            for (LoopbackHost* host : hosts()) {
                fabric.addHost(host);
                const bool atA = host == hostA1.get() || host == hostA2.get();
                host->network->setMetadata(host->name, 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U,
                    atA ? WACN : netB, atA ? SYS_A : SYS_B, 1U, 1U);
            }

            configureSite(*hostA1, hostA2.get(), HOST_A1_RPC, HOST_A2_RPC);
            configureSite(*hostB1, hostB2.get(), HOST_B1_RPC, HOST_B2_RPC);

            fneB.radios.addEntry(ROAMER, true, "roamer");
            fneB.radios.addEntry(ROAMER_2, true, "second roamer");
            fneB.radios.addEntry(HOME_UNIT_B, true, "home unit");
            fneA.radios.addEntry(OWN_A, true, "own unit of A");

            // the upstream links carry P25 voice, as with the master's allowP25Traffic on
            FNETestHooks::setHostP25Enabled(fneA.traffic, true);
            FNETestHooks::setHostP25Enabled(fneB.traffic, true);

            // group voice is repeated only to peers the talkgroup rules permit, as in production
            fneB.talkgroups.addEntry(GROUP_B, 0U, true);
            fneA.talkgroups.addEntry(WGID_A, 0U, true);
            fneA.talkgroups.addEntry(WGID_A2, 0U, true);
            fneB.talkgroups.addEntry(GROUP_B2, 0U, true);

            // group $0FA1 is homed in B, which lets system A register it; A serves it on talkgroup 600
            REQUIRE(fneB.loadRoamingConfig(groupSystems));
            yaml::Node map;
            char mapText[96];
            ::snprintf(mapText, sizeof(mapText), "roamingGroupMap:\n  - %05X.911.0FA1=600\n  - %05X.911.0FA2=650\n", netB, netB);
            REQUIRE(yaml::Parse(map, std::string(mapText)));
            for (LoopbackHost* host : hostsA()) {
                REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*host->control, map["roamingGroupMap"], true));
            }

            loginAll();
        }

        /**
         * @brief Initializes a new instance of the SiteSystems class for one of the worlds a test runs on.
         * @param shapes Site shapes and system B's WACN.
         * @param thirdSystem Flag indicating system C (home of ROAMER_C, without a site) is added.
         */
        explicit SiteSystems(const Shapes& shapes, bool thirdSystem = false) :
            SiteSystems(shapes.singleA, shapes.singleB, thirdSystem, shapes.netB) { /* stub */ }

        /** @brief System B's system section: group $0FA1 may be registered by system A. */
        static constexpr const char* groupSystems = "p25RoamingGroupSystems:\n  - netId: \"DEE00\"\n    sysId: \"13B\"\n"
            "    talkgroups:\n      - 4001\n      - 4002\n";

        /**
         * @brief Gets system A's control channel host, or its single host.
         * @returns LoopbackHost& Host.
         */
        LoopbackHost& ccA() { return *hostA1; }
        /**
         * @brief Gets the host carrying system A's voice: its voice channel host, or its single host.
         * @returns LoopbackHost& Host.
         */
        LoopbackHost& voiceA() { return (hostA2 != nullptr) ? *hostA2 : *hostA1; }
        /**
         * @brief Gets system B's control channel host, or its single host.
         * @returns LoopbackHost& Host.
         */
        LoopbackHost& ccB() { return *hostB1; }
        /**
         * @brief Gets the host carrying system B's voice: its voice channel host, or its single host.
         * @returns LoopbackHost& Host.
         */
        LoopbackHost& voiceB() { return (hostB2 != nullptr) ? *hostB2 : *hostB1; }
        /**
         * @brief Gets the channel number system A's grants name.
         * @returns uint32_t Channel number.
         */
        uint32_t voiceChA() const { return (hostA2 != nullptr) ? VOICE_CH_NO : CONTROL_CH_NO; }
        /**
         * @brief Gets the channel number system B's grants name.
         * @returns uint32_t Channel number.
         */
        uint32_t voiceChB() const { return (hostB2 != nullptr) ? VOICE_CH_NO : CONTROL_CH_NO; }

        /**
         * @brief Gets every host of system A.
         * @returns std::vector<LoopbackHost*> Hosts.
         */
        std::vector<LoopbackHost*> hostsA() const
        {
            std::vector<LoopbackHost*> list = { hostA1.get() };
            if (hostA2 != nullptr) {
                list.push_back(hostA2.get());
            }

            return list;
        }

        /**
         * @brief Gets every host of system B.
         * @returns std::vector<LoopbackHost*> Hosts.
         */
        std::vector<LoopbackHost*> hostsB() const
        {
            std::vector<LoopbackHost*> list = { hostB1.get() };
            if (hostB2 != nullptr) {
                list.push_back(hostB2.get());
            }

            return list;
        }

        /**
         * @brief Gets every host.
         * @returns std::vector<LoopbackHost*> Hosts.
         */
        std::vector<LoopbackHost*> hosts() const
        {
            std::vector<LoopbackHost*> list = hostsA();
            for (LoopbackHost* host : hostsB()) {
                list.push_back(host);
            }

            return list;
        }

        /**
         * @brief Tests whether the host carrying a site's voice may carry a group: a voice channel host holds the
         *  control channel's permit for it, a single host its own grant.
         * @param voice Host carrying the site's voice.
         * @param dstId Talkgroup.
         * @returns bool True if the host carries the talkgroup.
         */
        static bool carriesGroup(LoopbackHost& voice, uint32_t dstId)
        {
            if (voice.voiceChannel) {
                return HostTestHooks::p25PermittedDstId(*voice.control) == dstId;
            }

            return HostTestHooks::p25IsGranted(*voice.control, dstId);
        }

        /**
         * @brief Gets the home identity of the group of another system a site's voice host carries a talkgroup for: a
         *  voice channel host's permit names it, a single host's group grant record.
         * @param voice Host carrying the site's voice.
         * @param dstId Talkgroup.
         * @returns SGID Group identity (all zero when none).
         */
        static SGID carriedGroup(LoopbackHost& voice, uint32_t dstId)
        {
            if (voice.voiceChannel) {
                return HostTestHooks::p25PermittedGroup(*voice.control);
            }

            SGID sgid;
            if (!HostTestHooks::p25GroupCallGrant(*voice.control, dstId, sgid)) {
                return SGID();
            }

            return sgid;
        }

        /**
         * @brief Gets the WACN ID of a system of the world.
         * @param sysId System ID.
         * @returns uint32_t WACN ID.
         */
        uint32_t netOf(uint32_t sysId) const { return (sysId == SYS_B) ? netB : ((sysId == SYS_C) ? netC : WACN); }

        /**
         * @brief Registers the roamer at system A's site and returns the WUID it was accepted under.
         * @param unitId Roamer's home Unit ID.
         * @param sysId Roamer's home System ID.
         * @returns uint32_t WUID from the U_REG_RSP, or 0 if not accepted.
         */
        uint32_t registerRoamerAtA(uint32_t unitId = ROAMER, uint32_t sysId = SYS_B)
        {
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            unitRegRequest(netOf(sysId), sysId, unitId, raw);
            ccA().clearAir();
            REQUIRE(ccA().rf(raw));
            REQUIRE(fabric.pump());
            ccA().drainAir();

            // an SU of another WACN is answered in the extended format (TIA-102.AABC-E 6.2.21.2), its WUID the header
            //  Source Address and the RV in data octet 5
            if (netOf(sysId) != WACN) {
                CHECK(ccA().aired(p25::defines::TSBKO::IOSP_U_REG).empty());
                const std::vector<AirFrame> ext = ccA().airedAMBT(p25::defines::TSBKO::IOSP_U_REG);
                if (ext.empty() || ext.back().pduData.size() < 6U ||
                    (ext.back().pduData[5U] & 0x03U) != p25::defines::ResponseCode::ACCEPT) {
                    return 0U;
                }

                return ext.back().pduHeader.getLLId();
            }

            const std::vector<std::vector<uint8_t>> rsp = ccA().aired(p25::defines::TSBKO::IOSP_U_REG);
            if (rsp.empty() || ((rsp.back()[2U] >> 4) & 0x03U) != p25::defines::ResponseCode::ACCEPT) {
                return 0U;
            }

            return get24(rsp.back(), 7U);
        }

        /**
         * @brief Affiliates a registered roamer to the group homed in B at system A's site.
         * @param wuid The roamer's WUID.
         * @returns bool True if the extended affiliation response accepted it.
         */
        bool affiliateRoamerAtA(uint32_t wuid)
        {
            ccA().clearAir();
            ccA().select();
            REQUIRE(HostTestHooks::p25ProcessAMBT(*ccA().control, extendedGroupAff(wuid, netB, SYS_B, GROUP_B)));
            REQUIRE(fabric.pump());
            ccA().drainAir();
            const std::vector<AirFrame> rsp = ccA().airedAMBT(p25::defines::TSBKO::IOSP_GRP_AFF);
            return rsp.size() == 1U && (rsp[0U].pduData[8U] & 0x03U) == p25::defines::ResponseCode::ACCEPT;
        }

        /**
         * @brief Registers a unit of a system at that system's site.
         * @param host Control channel host or single host of the unit's own system.
         * @param sysId System ID of the host's system.
         * @param unitId Unit ID.
         * @returns bool True if accepted on air.
         */
        bool registerOwnUnit(LoopbackHost& host, uint32_t sysId, uint32_t unitId)
        {
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            unitRegRequest((sysId == SYS_B) ? netB : WACN, sysId, unitId, raw);
            host.clearAir();
            REQUIRE(host.rf(raw));
            REQUIRE(fabric.pump());
            host.drainAir();
            const std::vector<std::vector<uint8_t>> rsp = host.aired(p25::defines::TSBKO::IOSP_U_REG);
            return !rsp.empty() && ((rsp.back()[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::ACCEPT;
        }

        /**
         * @brief Affiliates an own unit to a group of its own system at that system's site.
         * @param host Control channel host or single host.
         * @param sysId System ID of the host's system.
         * @param unitId Unit ID.
         * @param groupId Group address.
         * @returns bool True if the abbreviated affiliation response accepted it.
         */
        bool affiliateOwnUnit(LoopbackHost& host, uint32_t sysId, uint32_t unitId, uint32_t groupId)
        {
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            groupAffRequest(unitId, sysId, groupId, raw);
            host.clearAir();
            REQUIRE(host.rf(raw));
            REQUIRE(fabric.pump());
            host.drainAir();
            const std::vector<std::vector<uint8_t>> rsp = host.aired(p25::defines::TSBKO::IOSP_GRP_AFF);
            return !rsp.empty() && (rsp.back()[2U] & 0x03U) == p25::defines::ResponseCode::ACCEPT;
        }

        /**
         * @brief Registers the roamer at A and the home unit at B and affiliates both to the group homed in B.
         * @returns uint32_t Roamer's WUID at A.
         */
        uint32_t joinGroup()
        {
            const uint32_t wuid = registerRoamerAtA();
            REQUIRE(wuid == WUID_START);
            REQUIRE(affiliateRoamerAtA(wuid));
            REQUIRE(registerOwnUnit(ccB(), SYS_B, HOME_UNIT_B));
            REQUIRE(affiliateOwnUnit(ccB(), SYS_B, HOME_UNIT_B, GROUP_B));
            return wuid;
        }

        /**
         * @brief Has a registered and affiliated roamer at A ask for a group voice channel and waits for the grant.
         * @param wuid Roamer's WUID at system A's site.
         * @returns bool True if A granted the mapped group and its voice host carries it.
         */
        bool grantRoamerGroupCall(uint32_t wuid)
        {
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            groupVoiceRequest(wuid, WGID_A, raw);
            REQUIRE(ccA().rf(raw));
            REQUIRE(fabric.pump());
            drainAll();
            return HostTestHooks::p25IsGranted(*ccA().control, WGID_A) && carriesGroup(voiceA(), WGID_A);
        }

        /**
         * @brief Has a radio key up on the host carrying a site's voice for a number of voice superframes.
         * @param voice Host the radio transmits on.
         * @param srcId Source address the radio uses on the site.
         * @param dstId Destination address the radio uses on the site.
         * @param dualWord True if the radio flags S and alternates the Source ID Extension with the voice-user word.
         * @param superframes Number of LDU1 and LDU2 pairs.
         * @param homeNetId WACN ID of the radio's home system, for the extension.
         * @param homeSysId System ID of the radio's home system, for the extension.
         * @param homeUnitId Unit ID of the radio in its home system, for the extension.
         * @param unitToUnit True if the radio sends the abbreviated private call word instead of group voice.
         * @returns bool True if the host accepted every frame.
         */
        bool talk(LoopbackHost& voice, uint32_t srcId, uint32_t dstId, bool dualWord, uint32_t superframes,
            uint32_t homeNetId = 0U, uint32_t homeSysId = SYS_B, uint32_t homeUnitId = ROAMER, bool unitToUnit = false)
        {
            using namespace p25::defines;

            p25::lc::LC user;
            user.setLCO(unitToUnit ? LCO::PRIVATE : LCO::GROUP);
            user.setMFId(MFG_STANDARD);
            user.setGroup(!unitToUnit);
            user.setPriority(4U);
            user.setSrcId(srcId);
            user.setDstId(dstId);
            user.setExplicitId(dualWord);

            p25::lc::LC extension;
            extension.setLCO(LCO::EXPLICIT_SOURCE_ID);
            extension.setMFId(MFG_STANDARD);
            extension.setNetId((homeNetId == 0U) ? netB : homeNetId);
            extension.setSysId(homeSysId);
            extension.setSrcId(homeUnitId);

            bool accepted = true;
            for (uint32_t i = 0U; i < superframes; i++) {
                accepted = voice.rfLDU1((dualWord && (i & 1U) == 1U) ? extension : user) && accepted;
                accepted = voice.rfLDU2() && accepted;
                REQUIRE(fabric.pump());
                drainAll();
            }

            return accepted;
        }

        /**
         * @brief Has the registered roamer at A call the registered home unit at B, which answers and proceeds.
         * @param wuid Roamer's WUID at system A's site.
         * @returns bool True if both sites granted the call.
         */
        bool placeRoamerCall(uint32_t wuid)
        {
            ccA().select();
            REQUIRE(HostTestHooks::p25ProcessAMBT(*ccA().control,
                extendedUnitRequest(p25::defines::TSBKO::IOSP_UU_VCH, wuid, netB, SYS_B, HOME_UNIT_B)));
            REQUIRE(fabric.pump());
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            uuAnswerResponse(HOME_UNIT_B, ROAMER, p25::defines::ResponseCode::ANS_PROCEED, raw);
            REQUIRE(ccB().rf(raw));
            REQUIRE(fabric.pump());
            drainAll();
            return HostTestHooks::p25IsU2UGranted(*ccA().control, wuid, 0U) &&
                HostTestHooks::p25IsU2UGranted(*ccB().control, ROAMER, HOME_UNIT_B);
        }

        /**
         * @brief Builds the p25RoamingConfirmedGroups key confirming the group $0FA1 (4001) of system B.
         * @param setupTime g-ccsetupT in tenths of a second.
         * @returns std::string System section text.
         */
        static std::string confirmedGroup(uint32_t setupTime)
        {
            return "p25RoamingConfirmedGroups:\n  - talkgroup: 4001\n    setupTime: " + std::to_string(setupTime) + "\n";
        }

        /**
         * @brief Takes a site's channel with a call of its own, as the site's control channel host grants it, and lets
         *  the host report its changed channel availability to its FNE. Only the hosts' timers advance, so the FNE
         *  clocks still start from zero when the test's request arrives (see LoopbackFabric::advance()).
         * @param cc Control channel host or single host of the site.
         * @param srcId Source address of the call.
         * @param dstId Talkgroup of the call.
         * @returns bool True if the network became quiescent.
         */
        bool occupy(LoopbackHost& cc, uint32_t srcId, uint32_t dstId)
        {
            cc.select();
            REQUIRE(HostTestHooks::p25SeedGrant(*cc.control, srcId, dstId, false));
            return fabric.advance(500U, 100U, false);
        }

        /**
         * @brief Ends the call that took a site's channel and lets the host report the channel available.
         * @param cc Control channel host or single host of the site.
         * @param dstId Talkgroup of the call.
         * @param ms Milliseconds advanced after the release.
         * @returns bool True if the network became quiescent.
         */
        bool release(LoopbackHost& cc, uint32_t dstId, uint32_t ms = 1000U)
        {
            cc.select();
            REQUIRE(HostTestHooks::p25ReleaseGrant(*cc.control, dstId));
            return fabric.advance(ms);
        }

        /**
         * @brief Drains what every host put on air into its air log.
         */
        void drainAll()
        {
            for (LoopbackHost* host : hosts()) {
                host->drainAir();
            }
        }

        /**
         * @brief Forgets every host's air log.
         */
        void clearAll()
        {
            for (LoopbackHost* host : hosts()) {
                host->clearAir();
            }
        }

        uint32_t netB;                              //!< WACN ID of system B.
        uint32_t netC;                              //!< WACN ID of system C.
        LoopbackFNE fneA;                           //!< System A's FNE (serving system of the roamer).
        LoopbackFNE fneB;                           //!< System B's FNE (home system of the roamer).
        std::unique_ptr<LoopbackFNE> fneC;          //!< System C's FNE (home of ROAMER_C), or nullptr.
        std::unique_ptr<LoopbackHost> hostA1;       //!< System A single host or control channel host.
        std::unique_ptr<LoopbackHost> hostA2;       //!< System A voice channel host, or nullptr for a single host site.
        std::unique_ptr<LoopbackHost> hostB1;       //!< System B single host or control channel host.
        std::unique_ptr<LoopbackHost> hostB2;       //!< System B voice channel host, or nullptr for a single host site.
        LoopbackPeerNetwork* linkB;                 //!< FNE B's upstream link to FNE A (owned by fneB).
        LoopbackPeerNetwork* linkC;                 //!< FNE C's upstream link to FNE A (owned by fneC), or nullptr.
        LoopbackFabric fabric;                      //!< Frame mover.

    private:
        /**
         * @brief Sets an FNE's upstream link to FNE A up as HostFNE::createPeerNetworks() does.
         * @param fne FNE owning the link.
         * @param link Upstream link.
         * @param linkId Peer ID of the link.
         * @param linkPort Loopback port of the link.
         * @param sysId System ID of the FNE's system.
         * @param name Name of the FNE.
         */
        void attachLink(LoopbackFNE& fne, LoopbackPeerNetwork* link, uint32_t linkId, uint16_t linkPort, uint32_t netId,
            uint32_t sysId, const char* name)
        {
            link->setMetadata(name, 0U, 0U, 0.0F, 0.0F, 0U, 0U, 0U, 0.0F, 0.0F, 0, "", 1U, netId, sysId, 1U, 1U);
            link->setLookups(&fne.radios, &fne.talkgroups);
            link->setPeerLookups(&fne.peers);
            link->setMasterPeerId(fne.peerId);
            link->setP25RoamingIdentity(netId, sysId, 0U);
            link->setP25RoamingUnitCall(true);
            fne.upstream.push_back(link);
            FNETestHooks::attachUpstreamPeer(fne.traffic, linkId, link);
            fabric.addLink(link, linkPort);
        }

        /**
         * @brief Configures one system's site: a single host, or a dedicated control channel whose only channel is the
         *  voice channel host and the voice channel host that reports to it.
         * @param cc Single host or control channel host.
         * @param vc Voice channel host, or nullptr for a single host site.
         * @param ccRpc RPC port of the control channel host.
         * @param vcRpc RPC port of the voice channel host.
         */
        static void configureSite(LoopbackHost& cc, LoopbackHost* vc, uint16_t ccRpc, uint16_t vcRpc)
        {
            if (vc == nullptr) {
                cc.configureSingleHostSite();
                return;
            }

            cc.configureRoamingControl({}, WUID_START, WUID_END, false);
            cc.select();
            HostTestHooks::p25ConfigureRFGrantSteering(*cc.control, false, true);
            cc.addVoiceChannel(VOICE_CH_NO, vcRpc);
            cc.installGrantRelease();
            vc->configureVoiceChannel(lookups::VoiceChData(CH_ID, CONTROL_CH_NO, ADDRESS, ccRpc, ""));
        }

        /**
         * @brief Runs the real login exchange of every endpoint, then has each control channel host announce its voice
         *  channel host to its FNE, as the host does after the voice channel's registration.
         */
        void loginAll()
        {
            linkB->startLogin();
            if (linkC != nullptr) {
                linkC->startLogin();
            }
            REQUIRE(fabric.pump());
            for (LoopbackHost* host : hosts()) {
                host->network->startLogin();
            }

            REQUIRE(fabric.pump());
            if (hostA2 != nullptr) {
                hostA1->select();
                REQUIRE(hostA1->network->announceSiteVCs({ HOST_A2_ID }));
            }
            if (hostB2 != nullptr) {
                hostB1->select();
                REQUIRE(hostB1->network->announceSiteVCs({ HOST_B2_ID }));
            }
            REQUIRE(fabric.pump());
        }
    };

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Classifies the link control words a host aired in LDU1s, setting aside the RFSS status broadcasts a host
     *  carrying its own control channel substitutes for a voice-user word every few superframes.
     * @param host Host whose air log is classified.
     * @param[out] users Voice-user link control words.
     * @param[out] extensions Source ID Extension words.
     * @param[out] others Count of other words, RFSS status broadcasts excluded.
     * @param[out] paired Count of voice-user words immediately followed by a Source ID Extension word.
     * @returns size_t Count of RFSS status broadcast words.
     */
    size_t classifyAired(const LoopbackHost& host, std::vector<VoiceUser>& users, std::vector<SourceExtension>& extensions,
        uint32_t& others, uint32_t& paired)
    {
        const std::vector<std::vector<uint8_t>> words = host.airedLDU1Words();
        classifyWords(words, users, extensions, others, paired);

        size_t status = 0U;
        for (const std::vector<uint8_t>& w : words) {
            status += ((w[0U] & 0x3FU) == p25::defines::LCO::RFSS_STS_BCAST) ? 1U : 0U;
        }

        others -= (uint32_t)status;
        return status;
    }

    /**
     * @brief Counts the terminators (TDU and TDU with link control) among traced voice messages.
     * @param voice Traced voice messages.
     * @returns size_t Terminator count.
     */
    size_t terminatorCount(const std::vector<NetVoice>& voice)
    {
        size_t count = 0U;
        for (const NetVoice& v : voice) {
            count += (v.duid == p25::defines::DUID::TDU || v.duid == p25::defines::DUID::TDULC) ? 1U : 0U;
        }

        return count;
    }

    /**
     * @brief Counts the voice messages (LDU1, LDU2, TDU and TDU with link control) between two loopback ports whose talker
     *  SUID field names a talker.
     * @param trace Fabric trace.
     * @param from Loopback port of the sender.
     * @param to Loopback port of the receiver.
     * @param talker Talker the field must name.
     * @returns size_t Count of voice messages carrying the field with that talker.
     */
    size_t talkerFields(const std::vector<LoopbackFabric::Trace>& trace, uint16_t from, uint16_t to, const network::roaming::SUID& talker)
    {
        const size_t offset = RTP_HEADER_LENGTH_BYTES + RTP_EXTENSION_HEADER_LENGTH_BYTES + RTP_FNE_HEADER_LENGTH_BYTES;
        size_t count = 0U;
        for (const LoopbackFabric::Trace& datagram : trace) {
            if (datagram.from != from || datagram.to != to || datagram.data.size() < offset + 24U ||
                ::memcmp(datagram.data.data() + offset, TAG_P25_DATA, 4U) != 0) {
                continue;
            }

            const uint8_t duid = datagram.data[offset + 22U];
            if (duid != p25::defines::DUID::LDU1 && duid != p25::defines::DUID::LDU2 && duid != p25::defines::DUID::TDU &&
                duid != p25::defines::DUID::TDULC) {
                continue;
            }

            network::roaming::SUID field;
            if (network::BaseNetwork::readP25TalkerSuid(datagram.data.data() + offset, (uint32_t)(datagram.data.size() - offset), field) &&
                field == talker) {
                count++;
            }
        }

        return count;
    }
} // namespace

TEST_CASE("P25 single host roaming loopback: a roamer registers and joins a group of its home, and a home unit joins it at home",
    "[p25][roaming][roamloop][singlehost][registration]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.registerRoamerAtA();
            REQUIRE(wuid == WUID_START);
            CHECK(HostTestHooks::p25IsUnitReg(*world.ccA().control, wuid));

            // the home FNE holds the location record, the serving FNE the served record of the site's host
            const SUID roamer = { world.netB, SYS_B, ROAMER };
            network::P25RoamingService::HomeRecord home;
            CHECK(world.fneB.traffic.roaming()->homeRecord(roamer, home));
            network::P25RoamingService::ServingRecord serving;
            REQUIRE(world.fneA.traffic.roaming()->servingRecord(roamer, serving));
            CHECK(serving.link.peerId == HOST_A1_ID);

            // the extended response names the group by its home identity and assigns the mapped talkgroup
            REQUIRE(world.affiliateRoamerAtA(wuid));
            const std::vector<AirFrame> rsp = world.ccA().airedAMBT(TSBKO::IOSP_GRP_AFF);
            REQUIRE(rsp.size() == 1U);
            CHECK(rsp[0U].pduHeader.getLLId() == wuid);
            CHECK(((uint32_t)rsp[0U].pduData[2U] << 8 | rsp[0U].pduData[3U]) == GROUP_B);
            CHECK(((uint32_t)rsp[0U].pduData[6U] << 8 | rsp[0U].pduData[7U]) == WGID_A);
            CHECK(HostTestHooks::p25IsGroupAff(*world.ccA().control, wuid, WGID_A));

            REQUIRE(world.registerOwnUnit(world.ccB(), SYS_B, HOME_UNIT_B));
            REQUIRE(world.affiliateOwnUnit(world.ccB(), SYS_B, HOME_UNIT_B, GROUP_B));
            CHECK(HostTestHooks::p25IsGroupAff(*world.ccB().control, HOME_UNIT_B, GROUP_B));
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a roamer's group grant names the site's voice channel and the group's home",
    "[p25][roaming][roamloop][singlehost][group]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.joinGroup();
            world.clearAll();

            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            groupVoiceRequest(wuid, WGID_A, raw);
            REQUIRE(world.ccA().rf(raw));
            REQUIRE(world.fabric.pump());
            world.drainAll();

            CHECK(world.ccA().aired(TSBKO::OSP_DENY_RSP).empty());
            const std::vector<std::vector<uint8_t>> grant = world.ccA().aired(TSBKO::IOSP_GRP_VCH);
            REQUIRE_FALSE(grant.empty());
            CHECK(((uint32_t)grant.back()[5U] << 8 | grant.back()[6U]) == WGID_A);
            CHECK(get24(grant.back(), 7U) == wuid);
            CHECK((grant.back()[3U] >> 4) == CH_ID);
            CHECK((((uint32_t)(grant.back()[3U] & 0x0FU) << 8) | grant.back()[4U]) == world.voiceChA());
            CHECK(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));

            // the host carrying the voice knows the group by its home identity
            CHECK(SiteSystems::carriesGroup(world.voiceA(), WGID_A));
            const SGID group = SiteSystems::carriedGroup(world.voiceA(), WGID_A);
            CHECK(group.netId == world.netB);
            CHECK(group.sysId == SYS_B);
            CHECK(group.groupId == GROUP_B);
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a roamer's group voice is carried to the group's home sites by the FNEs",
    "[p25][roaming][roamloop][singlehost][group]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.joinGroup();
            REQUIRE(world.grantRoamerGroupCall(wuid));
            world.fabric.trace.clear();

            REQUIRE(world.talk(world.voiceA(), wuid, WGID_A, false, 8U));

            // the site names the talker by its home Unit ID and the group by its home identity; both are flagged
            const std::vector<NetVoice> fromSite = tracedVoice(world.fabric.trace, world.voiceA().port, FNE_A_PORT);
            REQUIRE(fromSite.size() == 16U);
            for (const NetVoice& v : fromSite) {
                CHECK(v.srcId == ROAMER);
                CHECK(v.dstId == GROUP_B);
                CHECK(v.sysId == SYS_B);
                CHECK(v.netId == world.netB);
                CHECK(v.controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
            }

            const std::vector<NetVoice> overLink = tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT);
            REQUIRE(overLink.size() == 16U);
            for (const NetVoice& v : overLink) {
                CHECK(v.srcId == ROAMER);
                CHECK(v.dstId == GROUP_B);
                CHECK(v.controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
            }

            // the group home delivers it to every host of its site as its own unit on its own group, nothing flagged
            for (LoopbackHost* host : world.hostsB()) {
                const std::vector<NetVoice> delivered = tracedVoice(world.fabric.trace, FNE_B_PORT, host->port);
                REQUIRE(delivered.size() == 16U);
                for (const NetVoice& v : delivered) {
                    CHECK(v.srcId == ROAMER);
                    CHECK(v.dstId == GROUP_B);
                    CHECK(v.controlByte == 0U);
                }
            }

            // nothing returns to the serving site
            for (LoopbackHost* host : world.hostsA()) {
                CHECK(tracedVoice(world.fabric.trace, FNE_A_PORT, host->port).empty());
            }
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a roamer's group voice is granted and aired at the group's home site",
    "[p25][roaming][roamloop][singlehost][group]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.joinGroup();
            REQUIRE(world.grantRoamerGroupCall(wuid));
            REQUIRE(world.talk(world.voiceA(), wuid, WGID_A, false, 8U));
            REQUIRE(world.fabric.advance(1000U));
            world.drainAll();

            // the home site granted its voice channel for the group, naming the roamer's home Unit ID
            CHECK(HostTestHooks::p25IsGranted(*world.ccB().control, GROUP_B));
            CHECK(SiteSystems::carriesGroup(world.voiceB(), GROUP_B));
            const std::vector<std::vector<uint8_t>> grant = world.ccB().aired(TSBKO::IOSP_GRP_VCH);
            REQUIRE_FALSE(grant.empty());
            CHECK(((uint32_t)grant.back()[5U] << 8 | grant.back()[6U]) == GROUP_B);
            CHECK(get24(grant.back(), 7U) == ROAMER);
            CHECK((((uint32_t)(grant.back()[3U] & 0x0FU) << 8) | grant.back()[4U]) == world.voiceChB());

            // and airs the talker as the roamer's home identity on a group of its own system: voice-user LC 0, S clear,
            //  no Source ID Extension
            std::vector<VoiceUser> users;
            std::vector<SourceExtension> extensions;
            uint32_t others = 0U, paired = 0U;
            const size_t status = classifyAired(world.voiceB(), users, extensions, others, paired);
            REQUIRE(users.size() + status == 8U);
            for (const VoiceUser& u : users) {
                CHECK(u.lco == LCO::GROUP);
                CHECK_FALSE(u.explicitSource);
                CHECK(u.target == GROUP_B);
                CHECK(u.source == ROAMER);
            }
            CHECK(extensions.empty());
            CHECK(others == 0U);
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a roamer's radio that flags S and sends the Source ID Extension keeps its call",
    "[p25][roaming][roamloop][singlehost][group]")
{
    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.joinGroup();
            REQUIRE(world.grantRoamerGroupCall(wuid));
            world.fabric.trace.clear();

            CHECK(world.talk(world.voiceA(), wuid, WGID_A, true, 8U));

            const std::vector<NetVoice> fromSite = tracedVoice(world.fabric.trace, world.voiceA().port, FNE_A_PORT);
            REQUIRE(fromSite.size() == 16U);
            for (const NetVoice& v : fromSite) {
                CHECK(v.srcId == ROAMER);
                CHECK(v.dstId == GROUP_B);
                CHECK(v.controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
            }

            CHECK(tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT).size() == 16U);
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a roamer's call end names one terminator, reaches the group home and releases the grant",
    "[p25][roaming][roamloop][singlehost][group]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.joinGroup();
            REQUIRE(world.grantRoamerGroupCall(wuid));
            REQUIRE(world.talk(world.voiceA(), wuid, WGID_A, false, 4U));
            world.fabric.trace.clear();

            REQUIRE(world.voiceA().rfTDU());
            REQUIRE(world.fabric.pump());
            REQUIRE(world.fabric.advance(3000U));
            world.drainAll();

            // the terminator is named as the call's voice was, once
            const std::vector<NetVoice> ended = tracedVoice(world.fabric.trace, world.voiceA().port, FNE_A_PORT);
            REQUIRE_FALSE(ended.empty());
            CHECK(terminatorCount(ended) == 1U);
            CHECK(ended.back().duid == DUID::TDU);
            CHECK(ended.back().srcId == ROAMER);
            CHECK(ended.back().dstId == GROUP_B);
            CHECK(ended.back().sysId == SYS_B);
            CHECK(ended.back().netId == world.netB);
            CHECK(ended.back().controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));

            const std::vector<NetVoice> overLink = tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT);
            REQUIRE_FALSE(overLink.empty());
            CHECK(overLink.back().duid == DUID::TDU);
            CHECK(overLink.back().srcId == ROAMER);
            CHECK(overLink.back().dstId == GROUP_B);

            // the group home's site heard the terminator and is no longer keyed by the network voice
            const std::vector<NetVoice> home = tracedVoice(world.fabric.trace, FNE_B_PORT, world.voiceB().port);
            REQUIRE_FALSE(home.empty());
            CHECK((home.back().duid == DUID::TDU || home.back().duid == DUID::TDULC));
            CHECK(HostTestHooks::p25NetState(*world.voiceB().control) == RS_NET_IDLE);

            // the serving site released the grant (and a voice channel host its permit)
            CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
            CHECK_FALSE(SiteSystems::carriesGroup(world.voiceA(), WGID_A));
            CHECK(SiteSystems::carriedGroup(world.voiceA(), WGID_A).groupId == 0U);
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a roamer's terminator lost toward the group home still ends the talk spurt at its site",
    "[p25][roaming][roamloop][singlehost][group]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.joinGroup();
            REQUIRE(world.grantRoamerGroupCall(wuid));
            REQUIRE(world.talk(world.voiceA(), wuid, WGID_A, false, 4U));
            CHECK(HostTestHooks::p25NetState(*world.voiceB().control) == RS_NET_AUDIO);
            world.fabric.trace.clear();

            world.fabric.loses = [](const LoopbackFabric::Trace& datagram) {
                const size_t offset = RTP_HEADER_LENGTH_BYTES + RTP_EXTENSION_HEADER_LENGTH_BYTES + RTP_FNE_HEADER_LENGTH_BYTES;
                return datagram.from == FNE_A_PORT && datagram.to == LINK_B_PORT && datagram.data.size() >= offset + 24U &&
                    ::memcmp(datagram.data.data() + offset, TAG_P25_DATA, 4U) == 0 &&
                    (datagram.data[offset + 22U] == DUID::TDU || datagram.data[offset + 22U] == DUID::TDULC);
            };
            REQUIRE(world.voiceA().rfTDU());
            REQUIRE(world.fabric.pump());
            world.drainAll();
            world.fabric.loses = nullptr;
            CHECK(world.fabric.lost.size() == 1U);
            CHECK(tracedVoice(world.fabric.trace, FNE_B_PORT, world.voiceB().port).empty());

            // the home's site ends on its own network voice watchdog; the serving site released its grant
            REQUIRE(world.fabric.advance(3000U));
            world.drainAll();
            CHECK(HostTestHooks::p25NetState(*world.voiceB().control) == RS_NET_AUDIO);
            world.voiceB().select();
            HostTestHooks::p25NetworkWatchdog(*world.voiceB().control).clock(0x7FFFFFFFU);
            HostTestHooks::p25RunOutCallTermination(*world.voiceB().control);
            CHECK(HostTestHooks::p25NetState(*world.voiceB().control) == RS_NET_IDLE);
            CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
        }
    }
}

TEST_CASE("P25 single host roaming loopback: the network rejecting a roamer's call in progress names its terminator",
    "[p25][roaming][roamloop][singlehost][group]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.joinGroup();
            REQUIRE(world.grantRoamerGroupCall(wuid));
            REQUIRE(world.talk(world.voiceA(), wuid, WGID_A, false, 4U));
            world.fabric.trace.clear();

            // a voice channel host holds no grant of its own; one is seeded to reach the path that tells the control
            //  channel (a single host holds the call's own grant)
            world.voiceA().select();
            if (world.voiceA().voiceChannel) {
                world.voiceA().chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
                REQUIRE(world.voiceA().chLookup.initializeRFCh(1U));
                REQUIRE(HostTestHooks::p25SeedGrant(*world.voiceA().control, wuid, WGID_A, false));
            }
            HostTestHooks::p25ProcessInCallCtrl(*world.voiceA().control, network::NET_ICC::REJECT_TRAFFIC, WGID_A);
            REQUIRE(world.fabric.pump());
            REQUIRE(world.fabric.advance(3000U));
            world.drainAll();

            const std::vector<NetVoice> ended = tracedVoice(world.fabric.trace, world.voiceA().port, FNE_A_PORT);
            REQUIRE(terminatorCount(ended) == 1U);
            CHECK(ended.back().duid == DUID::TDU);
            CHECK(ended.back().srcId == ROAMER);
            CHECK(ended.back().dstId == GROUP_B);
            CHECK(ended.back().sysId == SYS_B);
            CHECK(ended.back().controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
            const std::vector<NetVoice> overLink = tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT);
            REQUIRE_FALSE(overLink.empty());
            CHECK(overLink.back().duid == DUID::TDU);
            CHECK(overLink.back().dstId == GROUP_B);
            CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a roamer's terminator with link control names the group by its home identity",
    "[p25][roaming][roamloop][singlehost][group]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.joinGroup();
            REQUIRE(world.grantRoamerGroupCall(wuid));
            REQUIRE(world.talk(world.voiceA(), wuid, WGID_A, false, 4U));

            p25::lc::LC lc;
            lc.setLCO(LCO::GROUP);
            lc.setSrcId(wuid);
            lc.setDstId(WGID_A);
            uint8_t controlByte = 0U;
            world.voiceA().select();
            REQUIRE(HostTestHooks::p25RfTerminatorNetworkNaming(*world.voiceA().control, lc, controlByte));
            CHECK(lc.getSrcId() == ROAMER);
            CHECK(lc.getDstId() == GROUP_B);
            CHECK(lc.getSysId() == SYS_B);
            CHECK(lc.getNetId() == world.netB);
            CHECK(controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));

            // an own unit on a talkgroup of this system is left as it is
            p25::lc::LC own;
            own.setLCO(LCO::GROUP);
            own.setSrcId(OWN_A);
            own.setDstId(WGID_A + 1U);
            controlByte = 0U;
            REQUIRE(HostTestHooks::p25RfTerminatorNetworkNaming(*world.voiceA().control, own, controlByte));
            CHECK(own.getSrcId() == OWN_A);
            CHECK(own.getDstId() == WGID_A + 1U);
            CHECK(controlByte == 0U);
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a roamer's group call lost without a terminator still ends at the group's home",
    "[p25][roaming][roamloop][singlehost][group]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.joinGroup();
            REQUIRE(world.grantRoamerGroupCall(wuid));
            REQUIRE(world.talk(world.voiceA(), wuid, WGID_A, false, 4U));
            world.fabric.trace.clear();

            for (uint32_t i = 0U; i < 64U; i++) {
                uint8_t lost[P25_LDU_FRAME_LENGTH_BYTES + 2U];
                ::memset(lost, 0x00U, sizeof(lost));
                lost[0U] = modem::TAG_LOST;
                world.voiceA().rfFrame(lost, sizeof(lost));
            }
            REQUIRE(world.fabric.pump());
            REQUIRE(world.fabric.advance(1000U));
            world.drainAll();

            const std::vector<NetVoice> ended = tracedVoice(world.fabric.trace, world.voiceA().port, FNE_A_PORT);
            REQUIRE_FALSE(ended.empty());
            CHECK(ended.back().duid == DUID::TDU);
            CHECK(ended.back().srcId == ROAMER);
            CHECK(ended.back().dstId == GROUP_B);
            CHECK(ended.back().controlByte == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
            CHECK_FALSE(tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT).empty());
            CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a home unit's group voice is granted and aired to the roamer at the serving site",
    "[p25][roaming][roamloop][singlehost][group]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.joinGroup();
            (void)wuid;

            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            groupVoiceRequest(HOME_UNIT_B, GROUP_B, raw);
            REQUIRE(world.ccB().rf(raw));
            REQUIRE(world.fabric.pump());
            world.drainAll();
            REQUIRE(HostTestHooks::p25IsGranted(*world.ccB().control, GROUP_B));
            REQUIRE(SiteSystems::carriesGroup(world.voiceB(), GROUP_B));
            world.clearAll();
            world.fabric.trace.clear();

            REQUIRE(world.talk(world.voiceB(), HOME_UNIT_B, GROUP_B, false, 8U, world.netB, SYS_B, HOME_UNIT_B));
            REQUIRE(world.fabric.advance(2000U));
            world.drainAll();

            // the home names its own unit on its own group to its FNE, nothing flagged
            const std::vector<NetVoice> fromHome = tracedVoice(world.fabric.trace, world.voiceB().port, FNE_B_PORT);
            REQUIRE(fromHome.size() == 16U);
            for (const NetVoice& v : fromHome) {
                CHECK(v.srcId == HOME_UNIT_B);
                CHECK(v.dstId == GROUP_B);
                CHECK(v.controlByte == 0U);
            }

            // the serving site granted the mapped group and knows it by its home identity
            CHECK(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
            CHECK(SiteSystems::carriesGroup(world.voiceA(), WGID_A));
            CHECK(SiteSystems::carriedGroup(world.voiceA(), WGID_A).groupId == GROUP_B);

            // and airs the home unit, which has no address at the serving site, as source 0 flagged S with its home
            //  identity in the Source ID Extension that follows
            std::vector<VoiceUser> users;
            std::vector<SourceExtension> extensions;
            uint32_t others = 0U, paired = 0U;
            classifyAired(world.voiceA(), users, extensions, others, paired);
            REQUIRE(users.size() >= 3U);
            for (const VoiceUser& u : users) {
                CHECK(u.lco == LCO::GROUP);
                CHECK(u.explicitSource);
                CHECK(u.target == WGID_A);
                CHECK(u.source == 0U);
            }
            REQUIRE_FALSE(extensions.empty());
            for (const SourceExtension& e : extensions) {
                CHECK(e.netId == world.netB);
                CHECK(e.sysId == SYS_B);
                CHECK(e.unitId == HOME_UNIT_B);
            }
            CHECK(others == 0U);
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a roamer's call to a unit of its home is set up by unit call control and carries voice both ways",
    "[p25][roaming][roamloop][singlehost][u2u]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.registerRoamerAtA();
            REQUIRE(wuid == WUID_START);
            REQUIRE(world.registerOwnUnit(world.ccB(), SYS_B, HOME_UNIT_B));
            world.clearAll();

            // the roamer asks for a call to the home unit by its full identity; the home site asks the unit to answer
            world.ccA().select();
            REQUIRE(HostTestHooks::p25ProcessAMBT(*world.ccA().control,
                extendedUnitRequest(TSBKO::IOSP_UU_VCH, wuid, world.netB, SYS_B, HOME_UNIT_B)));
            REQUIRE(world.fabric.pump());
            world.drainAll();
            const std::vector<std::vector<uint8_t>> ansReq = world.ccB().aired(TSBKO::IOSP_UU_ANS);
            REQUIRE_FALSE(ansReq.empty());
            CHECK(get24(ansReq.back(), 4U) == HOME_UNIT_B);
            CHECK(get24(ansReq.back(), 7U) == ROAMER);
            world.clearAll();

            // the home unit proceeds: both sites grant, the calling site under the roamer's WUID
            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            uuAnswerResponse(HOME_UNIT_B, ROAMER, ResponseCode::ANS_PROCEED, raw);
            REQUIRE(world.ccB().rf(raw));
            REQUIRE(world.fabric.pump());
            world.drainAll();
            CHECK(world.ccA().aired(TSBKO::OSP_DENY_RSP).empty());
            CHECK(world.ccB().aired(TSBKO::OSP_DENY_RSP).empty());
            REQUIRE(HostTestHooks::p25IsU2UGranted(*world.ccA().control, wuid, 0U));
            REQUIRE(HostTestHooks::p25IsU2UGranted(*world.ccB().control, ROAMER, HOME_UNIT_B));
            const std::vector<AirFrame> grantA = world.ccA().airedAMBT(TSBKO::IOSP_UU_VCH);
            REQUIRE(grantA.size() == 1U);
            CHECK(grantA[0U].pduHeader.getLLId() == wuid);
            CHECK(get24(grantA[0U].pduData, 4U) == ROAMER);

            // the roamer keys up first, addressing the called unit as the grant named it
            world.clearAll();
            world.fabric.trace.clear();
            REQUIRE(world.talk(world.voiceA(), wuid, 0U, false, 8U, world.netB, SYS_B, ROAMER, true));
            REQUIRE(world.fabric.advance(1000U));
            world.drainAll();

            const std::vector<NetVoice> toFne = tracedVoice(world.fabric.trace, world.voiceA().port, FNE_A_PORT);
            REQUIRE(toFne.size() >= 14U);
            for (const NetVoice& v : toFne) {
                if (v.duid == DUID::TDU || v.duid == DUID::TDULC) {
                    continue;
                }
                CHECK(v.srcId == ROAMER);
                CHECK(v.dstId == HOME_UNIT_B);
                CHECK(v.sysId == SYS_B);
                CHECK(v.netId == world.netB);
                CHECK(v.controlByte == (network::NET_CTRL_U2U | network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
            }

            // the home site airs the roamer as a unit of its own system: abbreviated private call LC 3, no extension
            std::vector<VoiceUser> users;
            std::vector<SourceExtension> extensions;
            uint32_t others = 0U, paired = 0U;
            classifyAired(world.voiceB(), users, extensions, others, paired);
            REQUIRE(users.size() >= 6U);
            for (const VoiceUser& u : users) {
                CHECK(u.lco == LCO::PRIVATE);
                CHECK(u.target == HOME_UNIT_B);
                CHECK(u.source == ROAMER);
            }
            CHECK(extensions.empty());
            CHECK(others == 0U);

            // the roamer unkeys; the home unit replies on the grant its site holds
            REQUIRE(world.voiceA().rfTDU());
            REQUIRE(world.fabric.pump());
            REQUIRE(world.fabric.advance(1000U));
            world.clearAll();
            world.fabric.trace.clear();
            REQUIRE(world.talk(world.voiceB(), HOME_UNIT_B, ROAMER, false, 8U, world.netB, SYS_B, HOME_UNIT_B, true));
            REQUIRE(world.fabric.advance(1000U));
            world.drainAll();

            const std::vector<NetVoice> fromHome = tracedVoice(world.fabric.trace, world.voiceB().port, FNE_B_PORT);
            REQUIRE(fromHome.size() >= 14U);
            for (const NetVoice& v : fromHome) {
                if (v.duid == DUID::TDU || v.duid == DUID::TDULC) {
                    continue;
                }
                CHECK(v.srcId == HOME_UNIT_B);
                CHECK(v.dstId == ROAMER);
                CHECK((v.controlByte & network::NET_CTRL_U2U) != 0U);
            }

            // the calling site airs the home unit as source 0 flagged S: LCO 10 with the roamer's WUID as the target and
            //  the home Unit ID as Source ID, followed by the Source ID Extension with the home identity
            classifyAired(world.voiceA(), users, extensions, others, paired);
            REQUIRE(users.size() >= 3U);
            for (const VoiceUser& u : users) {
                CHECK(u.lco == LCO::PRIVATE_EXT);
                CHECK(u.explicitSource);
                CHECK(u.target == wuid);
                CHECK(u.source == HOME_UNIT_B);
            }
            REQUIRE_FALSE(extensions.empty());
            for (const SourceExtension& e : extensions) {
                CHECK(e.netId == world.netB);
                CHECK(e.sysId == SYS_B);
                CHECK(e.unitId == HOME_UNIT_B);
            }
            CHECK(others == 0U);

            // both grants are still held for the call
            CHECK(HostTestHooks::p25IsU2UGranted(*world.ccA().control, wuid, 0U));
            CHECK(HostTestHooks::p25IsU2UGranted(*world.ccB().control, ROAMER, HOME_UNIT_B));
        }
    }
}

TEST_CASE("P25 single host roaming loopback: the terminator of a roamer's unit call is named, keeps the grant and reaches the called unit's site",
    "[p25][roaming][roamloop][singlehost][u2u]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.registerRoamerAtA();
            REQUIRE(wuid == WUID_START);
            REQUIRE(world.registerOwnUnit(world.ccB(), SYS_B, HOME_UNIT_B));
            REQUIRE(world.placeRoamerCall(wuid));
            REQUIRE(world.talk(world.voiceA(), wuid, 0U, false, 4U, world.netB, SYS_B, ROAMER, true));
            world.fabric.trace.clear();

            REQUIRE(world.voiceA().rfTDU());
            REQUIRE(world.fabric.pump());
            REQUIRE(world.fabric.advance(1000U));
            world.drainAll();

            // the terminator names both parties by their home identity, as the call's voice did
            const std::vector<NetVoice> ended = tracedVoice(world.fabric.trace, world.voiceA().port, FNE_A_PORT);
            REQUIRE(ended.size() == 1U);
            CHECK(ended[0U].duid == DUID::TDU);
            CHECK(ended[0U].srcId == ROAMER);
            CHECK(ended[0U].dstId == HOME_UNIT_B);
            CHECK(ended[0U].sysId == SYS_B);
            CHECK((ended[0U].controlByte & (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID)) ==
                (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));

            // and crosses the system link to the called unit's site
            const std::vector<NetVoice> overLink = tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT);
            REQUIRE(overLink.size() == 1U);
            CHECK(overLink[0U].duid == DUID::TDU);
            CHECK((overLink[0U].controlByte & network::NET_CTRL_U2U) == network::NET_CTRL_U2U);
            size_t heard = 0U;
            for (LoopbackHost* host : world.hostsB()) {
                heard += tracedVoice(world.fabric.trace, FNE_B_PORT, host->port).size();
            }
            CHECK(heard >= 1U);

            // the grant stays for the other party's reply (message trunking of a unit-to-unit call)
            CHECK(HostTestHooks::p25IsU2UGranted(*world.ccA().control, wuid, 0U));
            CHECK(HostTestHooks::p25IsU2UGranted(*world.ccB().control, ROAMER, HOME_UNIT_B));
        }
    }
}

TEST_CASE("P25 single host roaming loopback: the terminator of the called unit's reply is carried to the roamer's site",
    "[p25][roaming][roamloop][singlehost][u2u]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.registerRoamerAtA();
            REQUIRE(wuid == WUID_START);
            REQUIRE(world.registerOwnUnit(world.ccB(), SYS_B, HOME_UNIT_B));
            REQUIRE(world.placeRoamerCall(wuid));
            REQUIRE(world.talk(world.voiceB(), HOME_UNIT_B, ROAMER, false, 4U, world.netB, SYS_B, HOME_UNIT_B, true));
            world.fabric.trace.clear();

            REQUIRE(world.voiceB().rfTDU());
            REQUIRE(world.fabric.pump());
            world.drainAll();

            const std::vector<NetVoice> fromHome = tracedVoice(world.fabric.trace, world.voiceB().port, FNE_B_PORT);
            REQUIRE(fromHome.size() == 1U);
            CHECK(fromHome[0U].duid == DUID::TDU);
            CHECK(fromHome[0U].srcId == HOME_UNIT_B);
            CHECK(fromHome[0U].dstId == ROAMER);
            const std::vector<NetVoice> overLink = tracedVoice(world.fabric.trace, LINK_B_PORT, FNE_A_PORT);
            REQUIRE(overLink.size() == 1U);
            CHECK(overLink[0U].duid == DUID::TDU);
            CHECK((overLink[0U].controlByte & network::NET_CTRL_U2U) == network::NET_CTRL_U2U);
            const std::vector<NetVoice> atRoamer = tracedVoice(world.fabric.trace, FNE_A_PORT, world.voiceA().port);
            REQUIRE(atRoamer.size() == 1U);
            CHECK(atRoamer[0U].duid == DUID::TDU);
            CHECK(atRoamer[0U].srcId == HOME_UNIT_B);

            REQUIRE(world.fabric.advance(1000U));
            CHECK(HostTestHooks::p25IsU2UGranted(*world.ccA().control, wuid, 0U));
        }
    }
}

TEST_CASE("P25 single host roaming loopback: the talkgroup hang after a network terminator keeps a roamer's unit call granted at a single host site",
    "[p25][roaming][roamloop][singlehost][u2u]")
{
    // a single host forcibly releases a grant still held when the talkgroup hang after network traffic expires; the
    //  grant of a unit-to-unit call with another system is held for the other party's reply instead
    const auto expireHang = [](SiteSystems& world, LoopbackHost& host) {
        Timer& hang = HostTestHooks::p25NetTGHang(*host.control);
        REQUIRE(hang.isRunning());
        hang.clock((hang.getTimeout() + 1U) * 1000U);
        host.select();
        host.control->clock();
        world.drainAll();
    };

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.registerRoamerAtA();
            REQUIRE(wuid == WUID_START);
            REQUIRE(world.registerOwnUnit(world.ccB(), SYS_B, HOME_UNIT_B));
            REQUIRE(world.placeRoamerCall(wuid));

            // the roamer talks and unkeys: the home site took the voice and its terminator from the network
            REQUIRE(world.talk(world.voiceA(), wuid, 0U, false, 4U, world.netB, SYS_B, ROAMER, true));
            REQUIRE(world.voiceA().rfTDU());
            REQUIRE(world.fabric.pump());
            world.drainAll();
            if (shapes.singleB) {
                expireHang(world, world.ccB());
            }
            CHECK(HostTestHooks::p25IsU2UGranted(*world.ccB().control, ROAMER, HOME_UNIT_B));

            // the home unit replies and unkeys: the serving site took the reply and its terminator from the network
            REQUIRE(world.talk(world.voiceB(), HOME_UNIT_B, ROAMER, false, 4U, world.netB, SYS_B, HOME_UNIT_B, true));
            REQUIRE(world.voiceB().rfTDU());
            REQUIRE(world.fabric.pump());
            world.drainAll();
            if (shapes.singleA) {
                expireHang(world, world.ccA());
            }
            CHECK(HostTestHooks::p25IsU2UGranted(*world.ccA().control, wuid, 0U));

            CHECK(HostTestHooks::p25UnitCallCount(*world.ccA().control) == 1U);
            CHECK(HostTestHooks::p25UnitCallCount(*world.ccB().control) == 1U);
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a roamer's unit call ends at both sites when either site releases its grant",
    "[p25][roaming][roamloop][singlehost][u2u]")
{
    for (const Shapes& shapes : WORLDS) {
        for (const bool atServing : { true, false }) {
            DYNAMIC_SECTION(shapes.name << (atServing ? ", released at the serving site" : ", released at the home site")) {
                SiteSystems world(shapes);
                const uint32_t wuid = world.registerRoamerAtA();
                REQUIRE(wuid == WUID_START);
                REQUIRE(world.registerOwnUnit(world.ccB(), SYS_B, HOME_UNIT_B));
                REQUIRE(world.placeRoamerCall(wuid));
                REQUIRE(world.talk(world.voiceA(), wuid, 0U, false, 4U, world.netB, SYS_B, ROAMER, true));
                REQUIRE(world.voiceA().rfTDU());
                REQUIRE(world.fabric.pump());
                REQUIRE(world.fabric.advance(1000U));
                REQUIRE(HostTestHooks::p25IsU2UGranted(*world.ccA().control, wuid, 0U));
                REQUIRE(HostTestHooks::p25IsU2UGranted(*world.ccB().control, ROAMER, HOME_UNIT_B));

                // the grant ends (released or timed out) at one site; the call is released across the network and
                //  the other site releases its grant
                if (atServing) {
                    REQUIRE(HostTestHooks::p25ReleaseU2UGrant(*world.ccA().control, wuid));
                }
                else {
                    REQUIRE(HostTestHooks::p25ReleaseU2UGrant(*world.ccB().control, HOME_UNIT_B));
                }

                REQUIRE(world.fabric.pump());
                REQUIRE(world.fabric.advance(1000U));
                world.drainAll();

                CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*world.ccA().control, wuid, 0U));
                CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*world.ccB().control, ROAMER, HOME_UNIT_B));
                CHECK(HostTestHooks::p25UnitCallCount(*world.ccA().control) == 0U);
                CHECK(HostTestHooks::p25UnitCallCount(*world.ccB().control) == 0U);
            }
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a roamer keying up without a grant is not carried",
    "[p25][roaming][roamloop][singlehost][group][deny]")
{
    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.joinGroup();
            world.clearAll();
            world.fabric.trace.clear();

            // no grant was asked for or given: the transmission reaches no FNE and is aired nowhere
            CHECK_FALSE(world.talk(world.voiceA(), wuid, WGID_A, false, 4U));
            CHECK(tracedVoice(world.fabric.trace, world.voiceA().port).empty());
            CHECK(tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT).empty());
            CHECK(tracedVoice(world.fabric.trace, FNE_B_PORT).empty());
            for (LoopbackHost* host : world.hostsB()) {
                CHECK(host->airedLDU1Words().empty());
            }
            CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
            CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccB().control, GROUP_B));

            // an own unit keying up on a talkgroup of this system without a grant is still granted by a single host
            //  (legacy group grant), as before roaming
            if (shapes.singleA) {
                REQUIRE(world.registerOwnUnit(world.ccA(), SYS_A, OWN_A));
                world.voiceA().select();
                world.voiceA().control->clearRFReject();
                world.fabric.trace.clear();
                world.talk(world.voiceA(), OWN_A, WGID_A + 1U, false, 2U);
                CHECK(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A + 1U));
                CHECK_FALSE(tracedVoice(world.fabric.trace, world.voiceA().port, FNE_A_PORT).empty());
            }
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a roamer whose WUID lapsed is refused a voice channel and its voice is not carried",
    "[p25][roaming][roamloop][singlehost][group][deny]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.joinGroup();

            HostTestHooks::p25UnitDereg(*world.ccA().control, wuid, true);
            REQUIRE(world.fabric.pump());
            world.clearAll();
            world.fabric.trace.clear();

            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            groupVoiceRequest(wuid, WGID_A, raw);
            REQUIRE(world.ccA().rf(raw));
            REQUIRE(world.fabric.pump());
            world.drainAll();

            const std::vector<std::vector<uint8_t>> command = world.ccA().aired(TSBKO::OSP_U_REG_CMD);
            REQUIRE_FALSE(command.empty());
            CHECK(get24(command.back(), 4U) == wuid);
            CHECK(world.ccA().aired(TSBKO::IOSP_GRP_VCH).empty());
            CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));

            CHECK_FALSE(world.talk(world.voiceA(), wuid, WGID_A, false, 4U));
            CHECK(tracedVoice(world.fabric.trace, world.voiceA().port).empty());
            CHECK(tracedVoice(world.fabric.trace, FNE_B_PORT).empty());
            for (LoopbackHost* host : world.hostsB()) {
                CHECK(host->airedLDU1Words().empty());
            }
        }
    }
}

TEST_CASE("P25 single host roaming loopback: an operator's inhibit and uninhibit of a roamer are delivered through its home and aired",
    "[p25][roaming][roamloop][singlehost][sd][inhibit]")
{
    using namespace p25::defines;

    for (const Shapes& shapes : WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            const uint32_t wuid = world.registerRoamerAtA();
            REQUIRE(wuid != 0U);

            REQUIRE(world.fneA.loadRoamingConfig("p25RoamingOperatorPeers:\n  - 1001\n"));
            REQUIRE(world.fneB.loadRoamingConfig(std::string(SiteSystems::groupSystems) +
                "p25RoamingInhibitSystems:\n  - netId: \"DEE00\"\n    sysId: \"13B\"\n"));

            const uint32_t functions[2U][2U] = { { ExtendedFunctions::INHIBIT, ExtendedFunctions::INHIBIT_ACK },
                { ExtendedFunctions::UNINHIBIT, ExtendedFunctions::UNINHIBIT_ACK } };
            for (const auto& function : functions) {
                world.clearAll();
                REQUIRE(world.ccA().control->writeRF_OperatorExtFunc(function[0U], WUID_FNE, wuid));
                REQUIRE(world.fabric.pump());
                world.drainAll();
                CHECK(world.fneB.traffic.roaming()->isHomeUnitInhibited(ROAMER) == (function[0U] == ExtendedFunctions::INHIBIT));

                // aired by the site's control channel as the extended EXT_FNCT CMD to the WUID, naming system A's General
                //  FNE address as the source
                CHECK(world.ccA().aired(TSBKO::IOSP_EXT_FNCT).empty());
                const std::vector<AirFrame> ext = world.ccA().airedAMBT(TSBKO::IOSP_EXT_FNCT);
                REQUIRE_FALSE(ext.empty());
                CHECK(ext[0U].pduHeader.getLLId() == wuid);
                CHECK(((uint32_t)ext[0U].pduData[2U] << 8 | ext[0U].pduData[3U]) == function[0U]);
                CHECK(get24(ext[0U].pduData, 4U) == WUID_FNE);
                if (world.hostA2 != nullptr) {
                    CHECK(world.hostA2->airedAMBT(TSBKO::IOSP_EXT_FNCT).empty());
                }

                // the roamer's acknowledgement ends the airing
                uint8_t raw[P25_TSBK_LENGTH_BYTES];
                extFunctionAck(function[1U], wuid, raw);
                REQUIRE(world.ccA().rf(raw));
                REQUIRE(world.fabric.advance(200U));
                world.clearAll();
                REQUIRE(world.fabric.advance(5000U));
                world.drainAll();
                CHECK(world.ccA().airedAMBT(TSBKO::IOSP_EXT_FNCT).empty());
            }

            CHECK_FALSE(world.fneB.traffic.roaming()->isHomeUnitInhibited(ROAMER));
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a confirmed group call waits with a queued response for the serving site's channel, then is granted",
    "[p25][roaming][roamloop][singlehost][group][confirmed]")
{
    using namespace p25::defines;
    using namespace network::roaming;

    for (const Shapes& shapes : CONFIRMED_WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);

            // the group home confirms calls of $0FA1 with a 10 s setup time
            REQUIRE(world.fneB.loadRoamingConfig(std::string(SiteSystems::groupSystems) + SiteSystems::confirmedGroup(100U)));
            const uint32_t wuid = world.joinGroup();

            // the serving site's only voice channel is taken by a call of its own
            REQUIRE(world.occupy(world.ccA(), OWN_A, WGID_A + 1U));
            world.clearAll();
            world.fabric.trace.clear();

            // the roamer asks for the group: the group home holds the floor for the serving site's channel and the site
            //  queues the request on air
            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            groupVoiceRequest(wuid, WGID_A, raw);
            REQUIRE(world.ccA().rf(raw));
            REQUIRE(world.fabric.advance(500U));
            world.drainAll();
            CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
            CHECK(world.ccA().aired(TSBKO::OSP_DENY_RSP).empty());
            CHECK(world.ccA().airedAMBT(TSBKO::OSP_DENY_RSP).empty());
            CHECK(world.ccA().aired(TSBKO::IOSP_GRP_VCH).empty());

            // the queued response names the group voice service, the channel resource reason, the site's talkgroup and the roamer
            const std::vector<std::vector<uint8_t>> queued = world.ccA().aired(TSBKO::OSP_QUE_RSP);
            REQUIRE_FALSE(queued.empty());
            for (const std::vector<uint8_t>& q : queued) {
                CHECK((q[2U] & 0xBFU) == (0x80U | TSBKO::IOSP_GRP_VCH));
                CHECK(q[3U] == ReasonCode::QUE_CHN_RESOURCE_NOT_AVAIL);
                CHECK(((uint32_t)q[5U] << 8 | q[6U]) == WGID_A);
                CHECK(get24(q, 7U) == wuid);
            }

            // on the link: the serving FNE set the call up confirmed with its RF resources unavailable, and the group home
            //  told it to wait; the FNE told its host which request is held
            const SGID group = { world.netB, SYS_B, GROUP_B };
            const std::vector<GroupCallMessage> setups = tracedGroupCall(world.fabric.trace, FNE_A_PORT, LINK_B_PORT,
                network::NET_SUBFUNC::ROAM_GRP_CALL_SETUP);
            REQUIRE(setups.size() == 1U);
            CHECK(setups[0U].sgid == group);
            CHECK((setups[0U].flags & ROAM_GRP_CALL_FLAG_CONFIRMED) != 0U);
            CHECK((setups[0U].flags & ROAM_GRP_CALL_FLAG_RF_AVAILABLE) == 0U);
            const std::vector<GroupCallMessage> waits = tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT,
                network::NET_SUBFUNC::ROAM_GRP_PTT_WAIT);
            REQUIRE(waits.size() == 1U);
            CHECK(waits[0U].sgid == group);
            CHECK(waits[0U].talker == SUID({ world.netB, SYS_B, ROAMER }));
            CHECK(tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT, network::NET_SUBFUNC::ROAM_GRP_PTT_GRANT).empty());
            const std::vector<GroupCallMessage> floorWait = tracedGroupCall(world.fabric.trace, FNE_A_PORT, world.ccA().port,
                network::NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT);
            REQUIRE(floorWait.size() == 1U);
            CHECK(floorWait[0U].sgid == group);
            CHECK(floorWait[0U].talker == SUID({ world.netB, SYS_B, ROAMER }));

            // the site's call ends: its channel is reported available and the group home grants the waiting request
            world.fabric.trace.clear();
            REQUIRE(world.release(world.ccA(), WGID_A + 1U));
            world.drainAll();
            CHECK(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
            CHECK(SiteSystems::carriesGroup(world.voiceA(), WGID_A));
            const std::vector<std::vector<uint8_t>> grant = world.ccA().aired(TSBKO::IOSP_GRP_VCH);
            REQUIRE_FALSE(grant.empty());
            CHECK(((uint32_t)grant.back()[5U] << 8 | grant.back()[6U]) == WGID_A);
            CHECK(get24(grant.back(), 7U) == wuid);
            CHECK((grant.back()[3U] >> 4) == CH_ID);
            CHECK((((uint32_t)(grant.back()[3U] & 0x0FU) << 8) | grant.back()[4U]) == world.voiceChA());
            CHECK(world.ccA().aired(TSBKO::OSP_DENY_RSP).empty());

            // the RF availability change reached the group home as a modification, and it granted the floor
            const std::vector<GroupCallMessage> status = tracedGroupCall(world.fabric.trace, world.ccA().port, FNE_A_PORT,
                network::NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS);
            REQUIRE_FALSE(status.empty());
            CHECK((status.front().flags & ROAM_GRP_HOST_RF_AVAILABLE) != 0U);

            // and, once the grant took the channel again, that it is unavailable
            CHECK((status.back().flags & ROAM_GRP_HOST_RF_AVAILABLE) == 0U);
            const std::vector<GroupCallMessage> modifies = tracedGroupCall(world.fabric.trace, FNE_A_PORT, LINK_B_PORT,
                network::NET_SUBFUNC::ROAM_GRP_CALL_MODIFY);
            REQUIRE(modifies.size() == 2U);
            CHECK((modifies[0U].flags & ROAM_GRP_CALL_FLAG_RF_AVAILABLE) != 0U);
            CHECK((modifies[1U].flags & ROAM_GRP_CALL_FLAG_RF_AVAILABLE) == 0U);
            CHECK(modifies[1U].sequence == modifies[0U].sequence + 1U);
            CHECK(tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT, network::NET_SUBFUNC::ROAM_GRP_PTT_GRANT).size() == 1U);

            // the talk spurt is carried to the group home's site and aired as the roamer's home identity
            world.clearAll();
            world.fabric.trace.clear();
            REQUIRE(world.talk(world.voiceA(), wuid, WGID_A, false, 4U));
            REQUIRE(world.fabric.advance(1000U));
            world.drainAll();
            CHECK(HostTestHooks::p25IsGranted(*world.ccB().control, GROUP_B));
            CHECK(SiteSystems::carriesGroup(world.voiceB(), GROUP_B));
            CHECK(tracedVoice(world.fabric.trace, world.voiceA().port, FNE_A_PORT).size() == 8U);
            std::vector<VoiceUser> users;
            std::vector<SourceExtension> extensions;
            uint32_t others = 0U, paired = 0U;
            classifyAired(world.voiceB(), users, extensions, others, paired);
            REQUIRE_FALSE(users.empty());
            for (const VoiceUser& u : users) {
                CHECK(u.target == GROUP_B);
                CHECK(u.source == ROAMER);
            }
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a confirmed group call's voice goes both ways once the call is granted",
    "[p25][roaming][roamloop][singlehost][group][confirmed]")
{
    using namespace p25::defines;
    using namespace network::roaming;

    for (const Shapes& shapes : CONFIRMED_WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            REQUIRE(world.fneB.loadRoamingConfig(std::string(SiteSystems::groupSystems) + SiteSystems::confirmedGroup(100U)));
            const uint32_t wuid = world.joinGroup();

            // everything is available: the confirmed call is granted at once, without a queued response
            world.clearAll();
            world.fabric.trace.clear();
            REQUIRE(world.grantRoamerGroupCall(wuid));
            CHECK(world.ccA().aired(TSBKO::OSP_QUE_RSP).empty());
            CHECK(tracedGroupCall(world.fabric.trace, 0U, 0U, network::NET_SUBFUNC::ROAM_GRP_PTT_WAIT).empty());
            const std::vector<GroupCallMessage> setups = tracedGroupCall(world.fabric.trace, FNE_A_PORT, LINK_B_PORT,
                network::NET_SUBFUNC::ROAM_GRP_CALL_SETUP);
            REQUIRE(setups.size() == 1U);
            CHECK((setups[0U].flags & ROAM_GRP_CALL_FLAG_CONFIRMED) != 0U);
            CHECK((setups[0U].flags & ROAM_GRP_CALL_FLAG_RF_AVAILABLE) != 0U);

            // the roamer talks and the group home's site airs it
            world.fabric.trace.clear();
            REQUIRE(world.talk(world.voiceA(), wuid, WGID_A, false, 4U));
            world.drainAll();
            CHECK(tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT).size() == 8U);
            CHECK(SiteSystems::carriesGroup(world.voiceB(), GROUP_B));
            CHECK(world.voiceB().airedVoiceFrames() > 0U);

            // the roamer lets go; the home unit keys up on the group at its site and the roamer's site airs it
            REQUIRE(world.voiceA().rfTDU());
            REQUIRE(world.fabric.pump());
            REQUIRE(world.fabric.advance(3000U));
            world.drainAll();
            world.clearAll();
            world.fabric.trace.clear();

            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            groupVoiceRequest(HOME_UNIT_B, GROUP_B, raw);
            REQUIRE(world.ccB().rf(raw));
            REQUIRE(world.fabric.advance(1000U));
            world.drainAll();
            REQUIRE(HostTestHooks::p25IsGranted(*world.ccB().control, GROUP_B));
            CHECK(world.ccB().aired(TSBKO::OSP_QUE_RSP).empty());
            world.clearAll();
            world.fabric.trace.clear();
            REQUIRE(world.talk(world.voiceB(), HOME_UNIT_B, GROUP_B, false, 4U, world.netB, SYS_B, HOME_UNIT_B));
            REQUIRE(world.fabric.advance(1000U));
            world.drainAll();

            CHECK(tracedVoice(world.fabric.trace, FNE_B_PORT, LINK_B_PORT).empty());
            const std::vector<NetVoice> overLink = tracedVoice(world.fabric.trace, LINK_B_PORT, FNE_A_PORT);
            REQUIRE_FALSE(overLink.empty());
            CHECK(overLink.front().srcId == HOME_UNIT_B);
            const std::vector<NetVoice> toSite = tracedVoice(world.fabric.trace, FNE_A_PORT, world.voiceA().port);
            REQUIRE_FALSE(toSite.empty());
            CHECK(world.voiceA().airedVoiceFrames() > 0U);
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a confirmed group call waits for a busy site of the group home that holds a member, then is granted",
    "[p25][roaming][roamloop][singlehost][group][confirmed]")
{
    using namespace p25::defines;
    using namespace network::roaming;

    for (const Shapes& shapes : CONFIRMED_WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            REQUIRE(world.fneB.loadRoamingConfig(std::string(SiteSystems::groupSystems) + SiteSystems::confirmedGroup(100U)));
            const uint32_t wuid = world.joinGroup();

            // the home site holds a member (the home unit) and its voice channel is taken by another call
            REQUIRE(world.occupy(world.ccB(), BUSY_UNIT_B, BUSY_GROUP_B));
            world.clearAll();
            world.fabric.trace.clear();

            // the serving site is free, but the group home does not start the call: the request waits and is queued on air
            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            groupVoiceRequest(wuid, WGID_A, raw);
            REQUIRE(world.ccA().rf(raw));
            REQUIRE(world.fabric.advance(500U));
            world.drainAll();
            CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
            CHECK(world.ccA().aired(TSBKO::IOSP_GRP_VCH).empty());
            CHECK(world.ccA().aired(TSBKO::OSP_DENY_RSP).empty());
            const std::vector<std::vector<uint8_t>> queued = world.ccA().aired(TSBKO::OSP_QUE_RSP);
            REQUIRE_FALSE(queued.empty());
            for (const std::vector<uint8_t>& q : queued) {
                CHECK((q[2U] & 0xBFU) == (0x80U | TSBKO::IOSP_GRP_VCH));
                CHECK(q[3U] == ReasonCode::QUE_CHN_RESOURCE_NOT_AVAIL);
                CHECK(((uint32_t)q[5U] << 8 | q[6U]) == WGID_A);
                CHECK(get24(q, 7U) == wuid);
            }

            const SGID group = { world.netB, SYS_B, GROUP_B };
            const std::vector<GroupCallMessage> setups = tracedGroupCall(world.fabric.trace, FNE_A_PORT, LINK_B_PORT,
                network::NET_SUBFUNC::ROAM_GRP_CALL_SETUP);
            REQUIRE(setups.size() == 1U);
            CHECK((setups[0U].flags & ROAM_GRP_CALL_FLAG_CONFIRMED) != 0U);
            CHECK((setups[0U].flags & ROAM_GRP_CALL_FLAG_RF_AVAILABLE) != 0U);
            const std::vector<GroupCallMessage> waits = tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT,
                network::NET_SUBFUNC::ROAM_GRP_PTT_WAIT);
            REQUIRE(waits.size() == 1U);
            CHECK(waits[0U].sgid == group);
            CHECK(waits[0U].talker == SUID({ world.netB, SYS_B, ROAMER }));
            CHECK(tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT, network::NET_SUBFUNC::ROAM_GRP_PTT_GRANT).empty());
            CHECK(tracedGroupCall(world.fabric.trace, FNE_A_PORT, world.ccA().port, network::NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT).size() == 1U);

            // the home site's call ends and its host reports the channel: the group home grants the waiting request
            world.fabric.trace.clear();
            REQUIRE(world.release(world.ccB(), BUSY_GROUP_B));
            world.drainAll();
            CHECK(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
            CHECK(SiteSystems::carriesGroup(world.voiceA(), WGID_A));
            const std::vector<std::vector<uint8_t>> grant = world.ccA().aired(TSBKO::IOSP_GRP_VCH);
            REQUIRE_FALSE(grant.empty());
            CHECK(((uint32_t)grant.back()[5U] << 8 | grant.back()[6U]) == WGID_A);
            CHECK(get24(grant.back(), 7U) == wuid);
            CHECK(tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT, network::NET_SUBFUNC::ROAM_GRP_PTT_GRANT).size() == 1U);

            // voice is carried to the home site, which now has its channel
            REQUIRE(world.talk(world.voiceA(), wuid, WGID_A, false, 4U));
            REQUIRE(world.fabric.advance(1000U));
            world.drainAll();
            CHECK(SiteSystems::carriesGroup(world.voiceB(), GROUP_B));
            CHECK(world.voiceB().airedVoiceFrames() > 0U);
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a confirmed group call held for a busy site is granted when the setup time expires",
    "[p25][roaming][roamloop][singlehost][group][confirmed]")
{
    using namespace p25::defines;
    using namespace network::roaming;

    for (const Shapes& shapes : CONFIRMED_WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);

            // a 7 s setup time; the home site's channel stays taken (its call lasts 15 s)
            REQUIRE(world.fneB.loadRoamingConfig(std::string(SiteSystems::groupSystems) + SiteSystems::confirmedGroup(70U)));
            const uint32_t wuid = world.joinGroup();
            REQUIRE(world.occupy(world.ccB(), BUSY_UNIT_B, BUSY_GROUP_B));
            world.clearAll();
            world.fabric.trace.clear();

            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            groupVoiceRequest(wuid, WGID_A, raw);
            REQUIRE(world.ccA().rf(raw));
            REQUIRE(world.fabric.advance(4000U));
            world.drainAll();

            // held, queued once on air, and the serving FNE sent its request once: it stopped asking when told to wait
            CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
            CHECK_FALSE(world.ccA().aired(TSBKO::OSP_QUE_RSP).empty());
            CHECK(tracedGroupCall(world.fabric.trace, FNE_A_PORT, LINK_B_PORT, network::NET_SUBFUNC::ROAM_GRP_PTT_REQUEST).size() == 1U);
            CHECK(tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT, network::NET_SUBFUNC::ROAM_GRP_PTT_WAIT).size() == 1U);

            // the serving FNE's wait timeout (5 s) repeated the request and the group home told it to wait again
            REQUIRE(world.fabric.advance(2000U));
            world.drainAll();
            CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
            CHECK(tracedGroupCall(world.fabric.trace, FNE_A_PORT, LINK_B_PORT, network::NET_SUBFUNC::ROAM_GRP_PTT_REQUEST).size() >= 2U);
            CHECK(tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT, network::NET_SUBFUNC::ROAM_GRP_PTT_WAIT).size() >= 2U);
            CHECK(tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT, network::NET_SUBFUNC::ROAM_GRP_PTT_GRANT).empty());
            CHECK(tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT, network::NET_SUBFUNC::ROAM_GRP_PTT_DENY).empty());

            // the setup time ends: the group home grants anyway (it does not hold a call past its setup time)
            REQUIRE(world.fabric.advance(2000U));
            world.drainAll();
            CHECK(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
            CHECK(HostTestHooks::p25IsGranted(*world.ccB().control, BUSY_GROUP_B));
            CHECK(SiteSystems::carriesGroup(world.voiceA(), WGID_A));
            const std::vector<std::vector<uint8_t>> grant = world.ccA().aired(TSBKO::IOSP_GRP_VCH);
            REQUIRE_FALSE(grant.empty());
            CHECK(get24(grant.back(), 7U) == wuid);
            const std::vector<GroupCallMessage> grants = tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT,
                network::NET_SUBFUNC::ROAM_GRP_PTT_GRANT);
            REQUIRE_FALSE(grants.empty());
            CHECK(grants[0U].talker == SUID({ world.netB, SYS_B, ROAMER }));
            CHECK(grants[0U].sgid == SGID({ world.netB, SYS_B, GROUP_B }));
            CHECK(world.ccA().aired(TSBKO::OSP_DENY_RSP).empty());
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a confirmed group call with an infinite setup time keeps waiting for the busy site",
    "[p25][roaming][roamloop][singlehost][group][confirmed]")
{
    using namespace p25::defines;
    using namespace network::roaming;

    for (const Shapes& shapes : CONFIRMED_WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            REQUIRE(world.fneB.loadRoamingConfig(std::string(SiteSystems::groupSystems) + SiteSystems::confirmedGroup(32767U)));
            const uint32_t wuid = world.joinGroup();

            // the home site's channel is taken by a call that lasts 15 s (the seeded grant's own timeout)
            REQUIRE(world.occupy(world.ccB(), BUSY_UNIT_B, BUSY_GROUP_B));
            world.fabric.trace.clear();

            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            groupVoiceRequest(wuid, WGID_A, raw);
            REQUIRE(world.ccA().rf(raw));
            REQUIRE(world.fabric.advance(12000U, 500U));
            world.drainAll();

            // twelve seconds pass, beyond the 10 s a setup time of 100 would have: still waiting, nobody denied
            CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
            CHECK(HostTestHooks::p25IsGranted(*world.ccB().control, BUSY_GROUP_B));
            CHECK(world.ccA().aired(TSBKO::OSP_DENY_RSP).empty());
            CHECK(tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT, network::NET_SUBFUNC::ROAM_GRP_PTT_DENY).empty());
            CHECK(tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT, network::NET_SUBFUNC::ROAM_GRP_PTT_GRANT).empty());

            // the site's call ends by its own timeout and the waiting request is granted
            REQUIRE(world.fabric.advance(5000U, 500U));
            world.drainAll();
            CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccB().control, BUSY_GROUP_B));
            CHECK(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a talker at the group home's own site is held at its first voice while the serving site is busy, then carried",
    "[p25][roaming][roamloop][singlehost][group][confirmed][!shouldfail]")
{
    using namespace p25::defines;
    using namespace network::roaming;

    // KNOWN DEFECT (product, not fixed here): the held talker's own site counts against the call. The home's control
    //  channel granted the unit's request itself, so its channel is taken by this very call and its host reports RF
    //  unavailable (GRP_HOST_RF_STATUS); P25RoamingGroupCallService::homeReady() (P25RoamingGroupCallService.cpp:1655-1660)
    //  walks every home site holding a member, the talker's site included, so "RF resources sufficient" never comes
    //  true when the serving site frees. The call starts only when Tgchstartconfirmed expires ("confirmed call
    //  starting (setup time expired)") and never with an infinite setup time; the held talk spurt is dropped for lack of
    //  voice by then. Expected: the talker's own site is not counted while its channel carries the held call, and the
    //  voice is carried as soon as the serving site frees.
    //
    // The harness sites are grant authoritative: the home's own control channel grants the unit's request itself and
    //  the FNE holds the talker at its first voice. A control channel that asks its FNE for the grant (delegated grant
    //  authority) is not reproduced by the harness.
    for (const Shapes& shapes : CONFIRMED_WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            REQUIRE(world.fneB.loadRoamingConfig(std::string(SiteSystems::groupSystems) + SiteSystems::confirmedGroup(100U)));
            const uint32_t wuid = world.joinGroup();
            (void)wuid;

            // the serving site holds a member (the roamer) and its channel is taken
            REQUIRE(world.occupy(world.ccA(), OWN_A, WGID_A + 1U));
            world.clearAll();
            world.fabric.trace.clear();

            // the home site grants the unit's request at once, as it does for any group of its own
            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            groupVoiceRequest(HOME_UNIT_B, GROUP_B, raw);
            REQUIRE(world.ccB().rf(raw));
            REQUIRE(world.fabric.advance(500U));
            world.drainAll();
            CHECK(HostTestHooks::p25IsGranted(*world.ccB().control, GROUP_B));
            CHECK(world.ccB().aired(TSBKO::OSP_QUE_RSP).empty());
            const std::vector<std::vector<uint8_t>> grant = world.ccB().aired(TSBKO::IOSP_GRP_VCH);
            REQUIRE_FALSE(grant.empty());
            CHECK(((uint32_t)grant.back()[5U] << 8 | grant.back()[6U]) == GROUP_B);
            CHECK(get24(grant.back(), 7U) == HOME_UNIT_B);

            // the unit's first voice is held: nothing reaches the serving site, which airs nothing
            world.clearAll();
            world.fabric.trace.clear();
            REQUIRE(world.talk(world.voiceB(), HOME_UNIT_B, GROUP_B, false, 1U, world.netB, SYS_B, HOME_UNIT_B));
            REQUIRE(world.fabric.advance(300U));
            world.drainAll();
            CHECK(tracedVoice(world.fabric.trace, LINK_B_PORT, FNE_A_PORT).empty());
            CHECK(tracedVoice(world.fabric.trace, FNE_A_PORT, world.voiceA().port).empty());
            CHECK(world.voiceA().airedVoiceFrames() == 0U);
            const std::vector<GroupCallMessage> setups = tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT,
                network::NET_SUBFUNC::ROAM_GRP_CALL_SETUP);
            REQUIRE(setups.size() == 1U);
            CHECK((setups[0U].flags & ROAM_GRP_CALL_FLAG_CONFIRMED) != 0U);
            CHECK(setups[0U].sgid == SGID({ world.netB, SYS_B, GROUP_B }));

            // the serving site's call ends while the unit keeps talking: the call starts and the voice is carried and
            //  aired to the roamer
            REQUIRE(world.release(world.ccA(), WGID_A + 1U, 300U));
            world.drainAll();
            world.clearAll();
            world.fabric.trace.clear();
            REQUIRE(world.talk(world.voiceB(), HOME_UNIT_B, GROUP_B, false, 4U, world.netB, SYS_B, HOME_UNIT_B));
            REQUIRE(world.fabric.advance(300U));
            world.drainAll();
            CHECK_FALSE(tracedVoice(world.fabric.trace, LINK_B_PORT, FNE_A_PORT).empty());
            CHECK(SiteSystems::carriesGroup(world.voiceA(), WGID_A));
            CHECK(world.voiceA().airedVoiceFrames() > 0U);
        }
    }
}

TEST_CASE("P25 single host roaming loopback: an emergency request on a confirmed group proceeds unconfirmed without waiting",
    "[p25][roaming][roamloop][singlehost][group][confirmed][emergency]")
{
    using namespace p25::defines;
    using namespace network::roaming;

    for (const Shapes& shapes : CONFIRMED_WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);
            REQUIRE(world.fneB.loadRoamingConfig(std::string(SiteSystems::groupSystems) + SiteSystems::confirmedGroup(100U)));
            const uint32_t wuid = world.joinGroup();

            // the group home's site is busy: a plain request would be held
            REQUIRE(world.occupy(world.ccB(), BUSY_UNIT_B, BUSY_GROUP_B));
            world.clearAll();
            world.fabric.trace.clear();

            // the roamer's group voice request carries the emergency service option
            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            groupVoiceRequest(wuid, WGID_A, raw);
            raw[2U] |= 0x80U;
            edac::CRC::addCCITT162(raw, P25_TSBK_LENGTH_BYTES);
            REQUIRE(world.ccA().rf(raw));
            REQUIRE(world.fabric.advance(500U));
            world.drainAll();

            // it is granted at once: nobody waits, nothing is queued, and the call was set up without the confirmed flag
            CHECK(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
            CHECK(world.ccA().aired(TSBKO::OSP_QUE_RSP).empty());
            CHECK(world.ccA().aired(TSBKO::OSP_DENY_RSP).empty());
            const std::vector<std::vector<uint8_t>> grant = world.ccA().aired(TSBKO::IOSP_GRP_VCH);
            REQUIRE_FALSE(grant.empty());
            CHECK(get24(grant.back(), 7U) == wuid);
            CHECK((grant.back()[2U] & 0x80U) != 0U);
            const std::vector<GroupCallMessage> setups = tracedGroupCall(world.fabric.trace, FNE_A_PORT, LINK_B_PORT,
                network::NET_SUBFUNC::ROAM_GRP_CALL_SETUP);
            REQUIRE(setups.size() == 1U);
            CHECK((setups[0U].flags & ROAM_GRP_CALL_FLAG_CONFIRMED) == 0U);
            CHECK((setups[0U].serviceOptions & ROAM_GRP_SVC_EMERGENCY) != 0U);
            CHECK(tracedGroupCall(world.fabric.trace, LINK_B_PORT, FNE_A_PORT, network::NET_SUBFUNC::ROAM_GRP_PTT_WAIT).empty());
            CHECK(tracedGroupCall(world.fabric.trace, FNE_A_PORT, world.ccA().port, network::NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT).empty());
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a group not listed as confirmed is granted at once while another group's call is held, on the same sites",
    "[p25][roaming][roamloop][singlehost][group][confirmed]")
{
    using namespace p25::defines;
    using namespace network::roaming;

    for (const Shapes& shapes : CONFIRMED_WORLDS) {
        DYNAMIC_SECTION(shapes.name) {
            SiteSystems world(shapes);

            // only $0FA1 is confirmed; the roamer and the home unit are members of both groups
            REQUIRE(world.fneB.loadRoamingConfig(std::string(SiteSystems::groupSystems) + SiteSystems::confirmedGroup(100U)));
            const uint32_t wuid = world.registerRoamerAtA();
            REQUIRE(wuid == WUID_START);
            REQUIRE(world.registerOwnUnit(world.ccB(), SYS_B, HOME_UNIT_B));
            for (const uint32_t groupId : { GROUP_B, GROUP_B2 }) {
                world.ccA().clearAir();
                world.ccA().select();
                REQUIRE(HostTestHooks::p25ProcessAMBT(*world.ccA().control, extendedGroupAff(wuid, world.netB, SYS_B, groupId)));
                REQUIRE(world.fabric.pump());
                world.ccA().drainAir();
                REQUIRE(world.affiliateOwnUnit(world.ccB(), SYS_B, HOME_UNIT_B, groupId));
            }

            // the home site's channel is taken
            REQUIRE(world.occupy(world.ccB(), BUSY_UNIT_B, BUSY_GROUP_B));
            world.clearAll();
            world.fabric.trace.clear();

            // the unlisted group's call is not held
            uint8_t raw[P25_TSBK_LENGTH_BYTES];
            groupVoiceRequest(wuid, WGID_A2, raw);
            REQUIRE(world.ccA().rf(raw));
            REQUIRE(world.fabric.advance(500U));
            world.drainAll();
            CHECK(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A2));
            CHECK(world.ccA().aired(TSBKO::OSP_QUE_RSP).empty());
            CHECK(world.ccA().aired(TSBKO::OSP_DENY_RSP).empty());
            const std::vector<std::vector<uint8_t>> grant = world.ccA().aired(TSBKO::IOSP_GRP_VCH);
            REQUIRE_FALSE(grant.empty());
            CHECK(((uint32_t)grant.back()[5U] << 8 | grant.back()[6U]) == WGID_A2);
            const std::vector<GroupCallMessage> setups = tracedGroupCall(world.fabric.trace, FNE_A_PORT, LINK_B_PORT,
                network::NET_SUBFUNC::ROAM_GRP_CALL_SETUP);
            REQUIRE(setups.size() == 1U);
            CHECK(setups[0U].sgid == SGID({ world.netB, SYS_B, GROUP_B2 }));
            CHECK((setups[0U].flags & ROAM_GRP_CALL_FLAG_CONFIRMED) == 0U);
            CHECK(tracedGroupCall(world.fabric.trace, 0U, 0U, network::NET_SUBFUNC::ROAM_GRP_PTT_WAIT).empty());
            CHECK(tracedGroupCall(world.fabric.trace, 0U, 0U, network::NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT).empty());
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a talker of a third system is carried in the talker field and aired with its Source ID Extension",
    "[p25][roaming][roamloop][singlehost][group][talker]")
{
    using namespace p25::defines;
    using network::roaming::SUID;

    for (const Shapes& shapes : WORLDS) {
        for (const uint32_t netC : { WACN, WACN_Y }) {
            DYNAMIC_SECTION(std::string(shapes.name) + ((netC != WACN) ? ", system C in a third WACN" : "")) {
                SiteSystems world(shapes.singleA, shapes.singleB, true, shapes.netB, netC);
                REQUIRE(world.registerOwnUnit(world.ccB(), SYS_B, HOME_UNIT_B));
                REQUIRE(world.affiliateOwnUnit(world.ccB(), SYS_B, HOME_UNIT_B, GROUP_B));

                // a roamer of system C registers at A and joins the group homed in B
                const uint32_t wuid = world.registerRoamerAtA(ROAMER_C, SYS_C);
                REQUIRE(wuid == WUID_START);
                REQUIRE(world.affiliateRoamerAtA(wuid));
                REQUIRE(world.grantRoamerGroupCall(wuid));
                world.clearAll();
                world.fabric.trace.clear();

                REQUIRE(world.talk(world.voiceA(), wuid, WGID_A, false, 8U, netC, SYS_C, ROAMER_C));
                REQUIRE(world.fabric.advance(1000U));
                world.drainAll();

                // the site names the group by its home identity and the talker, of neither system, as source 0
                const std::vector<NetVoice> fromSite = tracedVoice(world.fabric.trace, world.voiceA().port, FNE_A_PORT);
                REQUIRE(fromSite.size() == 16U);
                for (const NetVoice& v : fromSite) {
                    CHECK(v.srcId == 0U);
                    CHECK(v.dstId == GROUP_B);
                    CHECK(v.netId == world.netB);
                    CHECK(v.sysId == SYS_B);
                    CHECK(v.controlByte == network::NET_CTRL_DST_SUID);
                }

                // the talker's full identity travels in the talker field of every voice message from the site to its FNE;
                //  the FNE does not relay the field to the other system (the group home learns the talker from the PTT
                //  messages)
                const SUID talker = { netC, SYS_C, ROAMER_C };
                CHECK(talkerFields(world.fabric.trace, world.voiceA().port, FNE_A_PORT, talker) == 16U);
                const std::vector<NetVoice> overLink = tracedVoice(world.fabric.trace, FNE_A_PORT, LINK_B_PORT);
                REQUIRE(overLink.size() == 16U);
                CHECK(talkerFields(world.fabric.trace, FNE_A_PORT, LINK_B_PORT, talker) == 0U);

                // the group home's FNE gives its own site's hosts the talker flagged with its home identity in the header,
                //  as it does for any talker of another system on a group of its own, and no talker field
                for (LoopbackHost* host : world.hostsB()) {
                    const std::vector<NetVoice> toHost = tracedVoice(world.fabric.trace, FNE_B_PORT, host->port);
                    REQUIRE(toHost.size() == 16U);
                    for (const NetVoice& v : toHost) {
                        CHECK(v.srcId == ROAMER_C);
                        CHECK(v.sysId == SYS_C);
                        CHECK(v.netId == netC);
                        CHECK(v.dstId == GROUP_B);
                        CHECK(v.controlByte == network::NET_CTRL_SRC_SUID);
                    }

                    CHECK(talkerFields(world.fabric.trace, FNE_B_PORT, host->port, talker) == 0U);
                }

                // the group home's site airs the talker as source 0 flagged S with the full identity in the extension
                std::vector<VoiceUser> users;
                std::vector<SourceExtension> extensions;
                uint32_t others = 0U, paired = 0U;
                classifyAired(world.voiceB(), users, extensions, others, paired);
                REQUIRE(users.size() >= 3U);
                for (const VoiceUser& u : users) {
                    CHECK(u.lco == LCO::GROUP);
                    CHECK(u.explicitSource);
                    CHECK(u.target == GROUP_B);
                    CHECK(u.source == 0U);
                }
                REQUIRE_FALSE(extensions.empty());
                for (const SourceExtension& e : extensions) {
                    CHECK(e.netId == netC);
                    CHECK(e.sysId == SYS_C);
                    CHECK(e.unitId == ROAMER_C);
                }
            }
        }
    }
}

TEST_CASE("P25 single host roaming loopback: a roamer that moves home mid-call is still carried over its previous link until that site answers the home deregistration",
    "[p25][roaming][roamloop][singlehost][group][move]")
{
    using namespace p25::defines;
    using network::roaming::SUID;

    // The two-system harness can move a unit of system B from its serving system A to its own home site only (system C
    //  has no site, so a move between two serving systems cannot be driven); the previous link is system A's FNE link.
    //  The loopback delivers every frame at once, so the tail of the talk spurt that the home's FNE sees after the move
    //  is held back on the link (the loss rule keeps it) while the radio registers at its home site, then delivered:
    //  frames that were in flight on the link when the home record changed.
    for (const Shapes& shapes : WORLDS) {
      for (const bool othersRemain : { true, false }) {
        for (const bool answered : { false, true }) {
            DYNAMIC_SECTION(std::string(shapes.name) + (othersRemain ? ", another member stays at the previous site" :
                ", the unit was the last member at the previous site") + (answered ? ", the previous site answered before the tail arrives" :
                ", the previous site has not answered when the tail arrives")) {
                SiteSystems world(shapes);
                const uint32_t wuid = world.joinGroup();
                if (othersRemain) {
                    // a second roamer of the group's system stays registered and affiliated at the previous site, so the
                    //  site keeps its registration for the group
                    const uint32_t wuid2 = world.registerRoamerAtA(ROAMER_2);
                    REQUIRE(wuid2 != 0U);
                    REQUIRE(world.affiliateRoamerAtA(wuid2));
                }

                REQUIRE(world.grantRoamerGroupCall(wuid));
                REQUIRE(world.talk(world.voiceA(), wuid, WGID_A, false, 2U));
                const SUID roamer = { world.netB, SYS_B, ROAMER };
                network::P25RoamingService::HomeRecord home;
                REQUIRE(world.fneB.traffic.roaming()->homeRecord(roamer, home));
                const network::P25RoamingLink previous = home.link;
                CHECK(world.fneB.traffic.roaming()->homeUnitServedVia(roamer, previous));
                CHECK(HostTestHooks::p25NetState(*world.voiceB().control) == RS_NET_AUDIO);

                // Everything the serving site's FNE sends toward the home from here on is held on the link, in order: the
                //  tail of the talk spurt, its terminator and the call control that follows them (the end of the talk
                //  spurt). The previous site's answer to the home deregistration is lost.
                const size_t offset = RTP_HEADER_LENGTH_BYTES + RTP_EXTENSION_HEADER_LENGTH_BYTES + RTP_FNE_HEADER_LENGTH_BYTES;
                auto isDeregAnswer = [](const LoopbackFabric::Trace& datagram) {
                    return datagram.data.size() > RTP_HEADER_LENGTH_BYTES + 7U && datagram.data[RTP_HEADER_LENGTH_BYTES + 6U] == network::NET_FUNC::ROAMING &&
                        datagram.data[RTP_HEADER_LENGTH_BYTES + 7U] == network::NET_SUBFUNC::ROAM_HOME_DEREG_RSP;
                };
                world.fabric.loses = [](const LoopbackFabric::Trace& datagram) {
                    return datagram.from == FNE_A_PORT && datagram.to == LINK_B_PORT;
                };
                world.clearAll();
                world.fabric.trace.clear();
                world.fabric.lost.clear();
                REQUIRE(world.talk(world.voiceA(), wuid, WGID_A, false, 2U));
                REQUIRE(world.voiceA().rfTDU());
                REQUIRE(world.fabric.pump());
                CHECK(tracedVoice(world.fabric.trace, FNE_B_PORT, world.voiceB().port).empty());
                const std::vector<NetVoice> heldVoice = tracedVoice(world.fabric.lost);
                REQUIRE(heldVoice.size() == 5U);
                CHECK(terminatorCount(heldVoice) == 1U);

                // the radio registers at its home site: the home records it there and asks the previous site to let it go
                REQUIRE(world.registerOwnUnit(world.ccB(), SYS_B, ROAMER));
                world.drainAll();
                const bool recorded = world.fneB.traffic.roaming()->homeRecord(roamer, home);
                CHECK_FALSE((recorded && home.link == previous));
                CHECK(world.fneB.traffic.roaming()->homeUnitServedVia(roamer, previous));
                CHECK(HostTestHooks::p25NetState(*world.voiceB().control) == RS_NET_AUDIO);
                bool answerLost = false;
                for (const LoopbackFabric::Trace& datagram : world.fabric.lost) {
                    answerLost = answerLost || isDeregAnswer(datagram);
                }

                CHECK(answerLost);

                if (answered) {
                    // the previous site's answer reaches the home on a retransmission: the link is released
                    world.fabric.loses = nullptr;
                    REQUIRE(world.fabric.advance(10000U));
                    CHECK_FALSE(world.fneB.traffic.roaming()->homeUnitServedVia(roamer, previous));
                }

                // the held frames cross the link now
                world.fabric.trace.clear();
                world.clearAll();
                for (const LoopbackFabric::Trace& datagram : world.fabric.lost) {
                    if (isDeregAnswer(datagram)) {
                        continue;
                    }

                    LoopbackSocket::Datagram frame;
                    frame.data = datagram.data;
                    frame.address = endpointAddress(FNE_A_PORT, frame.addrLen);
                    world.linkB->loopback()->deliver(frame);
                }

                REQUIRE(world.fabric.pump());
                world.drainAll();

                if (!answered) {
                    // the tail and the terminator are carried to the home's site, which is no longer keyed afterwards
                    for (LoopbackHost* host : world.hostsB()) {
                        const std::vector<NetVoice> delivered = tracedVoice(world.fabric.trace, FNE_B_PORT, host->port);
                        REQUIRE(delivered.size() == 5U);
                        CHECK(terminatorCount(delivered) == 1U);
                        for (const NetVoice& v : delivered) {
                            CHECK(v.srcId == ROAMER);
                            CHECK(v.dstId == GROUP_B);
                        }
                    }

                    CHECK(HostTestHooks::p25NetState(*world.voiceB().control) == RS_NET_IDLE);
                }
                else {
                    // the previous site's frames for the unit are dropped now, the terminator included; nothing reaches the
                    //  home's site, which ends the call on its network voice watchdog
                    for (LoopbackHost* host : world.hostsB()) {
                        CHECK(tracedVoice(world.fabric.trace, FNE_B_PORT, host->port).empty());
                    }

                    CHECK(HostTestHooks::p25NetState(*world.voiceB().control) == RS_NET_AUDIO);
                    world.voiceB().select();
                    HostTestHooks::p25NetworkWatchdog(*world.voiceB().control).clock(0x7FFFFFFFU);
                    HostTestHooks::p25RunOutCallTermination(*world.voiceB().control);
                    CHECK(HostTestHooks::p25NetState(*world.voiceB().control) == RS_NET_IDLE);
                }

                // nothing stays granted or keyed anywhere once the call has run out
                REQUIRE(world.fabric.advance(40000U, 1000U));
                world.drainAll();
                CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccA().control, WGID_A));
                CHECK_FALSE(HostTestHooks::p25IsGranted(*world.ccB().control, GROUP_B));
                CHECK(HostTestHooks::p25NetState(*world.voiceB().control) == RS_NET_IDLE);
                CHECK(HostTestHooks::p25NetState(*world.voiceA().control) == RS_NET_IDLE);
            }
        }
      }
    }
}
