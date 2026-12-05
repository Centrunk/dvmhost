// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */

#include <catch2/catch_test_macros.hpp>

#include "fne/FNETestHooks.h"
#include "fne/HostFNE.h"
#include "fne/network/P25RoamingConfig.h"
#include "fne/network/P25RoamingService.h"
#include "fne/network/P25RoamingSuppDataService.h"
#include "fne/network/callhandler/TagP25Data.h"
#include "common/BitManipulation.h"
#include "common/lookups/PeerListLookup.h"
#include "common/lookups/RadioIdLookup.h"
#include "common/lookups/TalkgroupRulesLookup.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingSuppData.h"
#include "common/network/RTPFNEHeader.h"
#include "common/p25/P25Utils.h"
#include "common/p25/Sync.h"
#include "common/p25/lc/tsbk/IOSP_EXT_FNCT.h"
#include "common/p25/lc/tsbk/IOSP_RAD_MON.h"
#include "common/yaml/Yaml.h"

#include <cstring>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

using namespace network;
using namespace network::roaming;

// The radio inhibit and uninhibit policy of P25 roaming: the destination home refuses r-inh and r-uinh of its own units
//  from another system unless system.p25RoamingInhibitSystems lists it, the destination serving delivers them for a
//  roamer only from the roamer's home, and inhibit trunking blocks across a roaming link follow the same rules.

namespace {
    /** @brief Shared harness clock in milliseconds. */
    uint64_t g_now = 0U;
    /** @brief Next Serving Registration transaction ID. */
    uint32_t g_txnId = 0x2000U;

    /** @brief Delivery function for one link direction. */
    typedef std::function<void(uint8_t, const uint8_t*, uint32_t)> Delivery;

    /**
     * @brief Gives a request the parameter octets its function requires: Individual Regroup the fully qualified
     *  dynamic talkgroup (6 octets) and Radio Unit Monitor the basic form (1 octet); every other function none.
     * @param[in,out] msg Request.
     */
    void setRequestParams(SuppDataMessage& msg)
    {
        if (msg.function == SuppDataFunction::INDIV_REGROUP) {
            const uint8_t group[] = { 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x01U };
            msg.paramLen = sizeof(group);
            ::memcpy(msg.params, group, sizeof(group));
        }
        else if (msg.function == SuppDataFunction::RADIO_UNIT_MONITOR) {
            msg.paramLen = 1U;
            msg.params[0U] = 0x00U;
        }
    }

    /**
     * @brief Gets the parameter octets of a successful response to a request for a function.
     * @param function Function.
     * @returns std::vector<uint8_t> Response parameters (6 octets for Individual Regroup, otherwise none).
     */
    std::vector<uint8_t> successParams(uint8_t function)
    {
        return (function == SuppDataFunction::INDIV_REGROUP) ?
            std::vector<uint8_t>{ 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x01U } : std::vector<uint8_t>();
    }

    /** @brief WACN ID of every system in these tests. */
    const uint32_t WACN = 0xDEE00U;
    /** @brief Roaming SU X of system $911 (served at $13B). */
    const SUID X = { WACN, 0x911U, 0x0F4240U };
    /** @brief Roaming SU Y of system $222 (served at $333). */
    const SUID Y = { WACN, 0x222U, 0x00002AU };
    /** @brief SU Z of system $222, at its home site. */
    const SUID Z = { WACN, 0x222U, 0x00002BU };
    /** @brief Octet of the result in an encoded SD_RSP (TN.1000 SD Result, octet 41). */
    const uint32_t SD_RESULT_OCTET = 41U;
    /** @brief Wire value of SDE_CALLED_NOT_AUTH (TIA-102.BACD-B Table 6). */
    const uint8_t WIRE_CALLED_NOT_AUTH = 0x17U;
    /** @brief Wire value of SDE_SU_NR_AT_SERVING (TIA-102.BACD-B Table 6). */
    const uint8_t WIRE_SU_NR_AT_SERVING = 0x23U;
    /** @brief Wire value of SDE_CALLING_INHIBITED (TIA-102.BACD-B Table 6). */
    const uint8_t WIRE_CALLING_INHIBITED = 0x13U;
    /** @brief Wire value of SDE_CALLED_INHIBITED (TIA-102.BACD-B Table 6). */
    const uint8_t WIRE_CALLED_INHIBITED = 0x1DU;
    /** @brief Wire value of SDE_CALLING_NOT_AUTH (TIA-102.BACD-B Table 6). */
    const uint8_t WIRE_CALLING_NOT_AUTH = 0x16U;
    /** @brief Wire value of SDE_CALLED_NR (TIA-102.BACD-B Table 6). */
    const uint8_t WIRE_CALLED_NR = 0x15U;

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One message a fake endpoint received.
     */
    struct Received {
        uint8_t subFunc;                                //!< ROAMING sub-function.
        std::vector<uint8_t> data;                      //!< Message bytes.
    };

    /**
     * @brief Decodes the supplementary data messages of one sub-function from a capture.
     * @param rx Capture.
     * @param subFunc Sub-function.
     * @returns std::vector<SuppDataMessage> Messages.
     */
    std::vector<SuppDataMessage> decodeAll(const std::vector<Received>& rx, uint8_t subFunc)
    {
        std::vector<SuppDataMessage> out;
        for (const Received& r : rx) {
            SuppDataMessage msg;
            if (r.subFunc == subFunc && P25RoamingSuppData::decode(r.subFunc, r.data.data(), (uint32_t)r.data.size(), msg) == RoamDecode::OK)
                out.push_back(msg);
        }
        return out;
    }

    /**
     * @brief Gets the raw result octet of the single SD_RSP in a capture.
     * @param rx Capture.
     * @returns uint8_t Result octet (REQUIREs exactly one SD_RSP).
     */
    uint8_t rawResult(const std::vector<Received>& rx)
    {
        std::vector<const Received*> rsp;
        for (const Received& r : rx) {
            if (r.subFunc == NET_SUBFUNC::ROAM_SD_RSP)
                rsp.push_back(&r);
        }
        REQUIRE(rsp.size() == 1U);
        REQUIRE(rsp[0U]->data.size() > SD_RESULT_OCTET);
        return rsp[0U]->data[SD_RESULT_OCTET];
    }

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One FNE: production mobility and supplementary data services whose sends are delivered synchronously.
     */
    class SdFne : public P25RoamingServiceHost, public P25RoamingSuppDataHost {
    public:
        /**
         * @brief Initializes a new instance of the SdFne class.
         * @param net System WACN ID.
         * @param sys System ID.
         */
        SdFne(uint32_t net, uint32_t sys) :
            netId(net),
            sysId(sys),
            mobility(this),
            sd(&mobility, this, this),
            authorized(),
            disabled(),
            localPeers(),
            links(),
            warnings(0U)
        {
            mobility.setIdentity(net, sys, ROAM_DEFAULT_EXPIRES);
        }
        SdFne(const SdFne&) = delete;
        SdFne& operator=(const SdFne&) = delete;

        /**
         * @brief Delivers a send to the far end of the link.
         * @param link Link.
         * @param subFunc ROAMING sub-function.
         * @param data Encoded message.
         * @param length Message length.
         * @returns bool True if the link is wired.
         */
        bool sendRoaming(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length) override
        {
            auto it = links.find(link.key());
            if (it == links.end()) {
                return false;
            }

            it->second(subFunc, data, length);
            return true;
        }
        /**
         * @brief Answers from the authorized set.
         * @param unitId Unit ID.
         * @returns bool True if authorized.
         */
        bool isHomeUnitAuthorized(uint32_t unitId) override { return authorized.count(unitId) > 0U; }
        /**
         * @brief Answers from the authorized and disabled sets (every unit the RID ACL lists).
         * @param unitId Unit ID.
         * @returns bool True if listed.
         */
        bool isHomeUnitKnown(uint32_t unitId) override { return authorized.count(unitId) > 0U || disabled.count(unitId) > 0U; }
        /**
         * @brief Answers from the home-site registration map.
         * @param unitId Unit ID.
         * @returns uint32_t Home site peer ID or 0.
         */
        uint32_t findLocalUnitPeer(uint32_t unitId) override
        {
            auto it = localPeers.find(unitId);
            return (it == localPeers.end()) ? 0U : it->second;
        }
        /**
         * @brief Removes a home-site registration.
         * @param peerId Home site peer ID.
         * @param unitId Unit ID.
         */
        void removeLocalUnitRegistration(uint32_t peerId, uint32_t unitId) override
        {
            (void)peerId;
            localPeers.erase(unitId);
        }
        /**
         * @brief Ignores SUID routes.
         * @param suid SUID.
         * @param link Link.
         */
        void setUnitRoute(const SUID& suid, const P25RoamingLink& link) override { (void)suid; (void)link; }
        /**
         * @brief Ignores SUID routes.
         * @param suid SUID.
         * @param link Link.
         */
        void eraseUnitRoute(const SUID& suid, const P25RoamingLink& link) override { (void)suid; (void)link; }
        /**
         * @brief Homes no group.
         * @param groupId Group ID.
         * @param profile Profile (left at defaults).
         * @returns bool False.
         */
        bool findHomeGroup(uint32_t groupId, GroupServiceProfile& profile) override
        {
            (void)groupId;
            (void)profile;
            return false;
        }
        /**
         * @brief Counts the rate-limiter calls (every warning is logged).
         * @param peerId Peer ID.
         * @param suppressed Suppressed count (always 0).
         * @returns bool True.
         */
        bool ingressDropWarn(uint32_t peerId, uint32_t& suppressed) override
        {
            (void)peerId;
            suppressed = 0U;
            warnings++;
            return true;
        }
        /**
         * @brief Holds no local affiliation.
         * @param peerId Host peer ID.
         * @param suid Unit.
         * @param own Flag indicating an own unit.
         * @returns uint32_t 0.
         */
        uint32_t localGroupAffiliation(uint32_t peerId, const SUID& suid, bool own) override
        {
            (void)peerId;
            (void)suid;
            (void)own;
            return 0U;
        }
        /**
         * @brief Holds no local group peer.
         * @param groupId Talkgroup.
         * @returns std::vector<uint32_t> Empty.
         */
        std::vector<uint32_t> localGroupPeers(uint32_t groupId) override
        {
            (void)groupId;
            return std::vector<uint32_t>();
        }
        /**
         * @brief Ignores group emergencies.
         * @param msg Request.
         * @param hostPeers Host peers holding the group.
         */
        void groupEmergency(const SuppDataMessage& msg, const std::vector<uint32_t>& hostPeers) override
        {
            (void)msg;
            (void)hostPeers;
        }

        /**
         * @brief Dispatches a received ROAMING message as the FNE does.
         * @param link Ingress link.
         * @param subFunc ROAMING sub-function.
         * @param data Message bytes.
         * @param length Message length.
         */
        void receive(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length)
        {
            if (P25RoamingSuppData::isSuppDataMessage(subFunc, data, length))
                sd.process(link, subFunc, data, length, g_now);
            else
                mobility.process(link, subFunc, data, length, g_now);
        }

        uint32_t netId;
        uint32_t sysId;
        P25RoamingService mobility;
        P25RoamingSuppDataService sd;
        std::set<uint32_t> authorized;
        std::set<uint32_t> disabled;
        std::map<uint32_t, uint32_t> localPeers;
        std::map<uint64_t, Delivery> links;
        uint32_t warnings;
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One dvmhost site seen from its FNE: it records what the FNE sends and sends what a test tells it to.
     */
    class FakeHost {
    public:
        /**
         * @brief Initializes a new instance of the FakeHost class.
         * @param owner FNE the host logs in to.
         * @param peerId Host peer ID.
         */
        FakeHost(SdFne& owner, uint32_t peerId) :
            fne(owner),
            link({ peerId, false }),
            rfss({ owner.netId, owner.sysId, 1U }),
            rx(),
            seq(0U)
        {
            fne.mobility.linkUp(link, true, false, fne.netId, fne.sysId, false);
            fne.links[link.key()] = [this](uint8_t s, const uint8_t* d, uint32_t l) { rx.push_back({ s, std::vector<uint8_t>(d, d + l) }); };
        }
        FakeHost(const FakeHost&) = delete;
        FakeHost& operator=(const FakeHost&) = delete;

        /**
         * @brief Registers a roamer with its home through the FNE.
         * @param suid Roamer.
         * @param[out] result Result the home answered, when not nullptr.
         * @param[out] flags Service flags of a successful answer, when not nullptr.
         * @param presence SU presence of the registration (RoamPresence::E); a timer refresh is not confirmed.
         * @returns bool True if the home answered success.
         */
        bool registerRoamer(const SUID& suid, uint8_t* result = nullptr, uint8_t* flags = nullptr,
            uint8_t presence = RoamPresence::CONFIRMED)
        {
            RoamingMessage reg;
            reg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
            reg.txnId = ++g_txnId;
            reg.suid = suid;
            reg.serving = rfss;
            reg.presence = presence;
            uint8_t buffer[MSG_ROAM_MAX_LEN];
            const uint32_t len = P25Roaming::encode(reg, buffer, sizeof(buffer));
            rx.clear();
            fne.receive(link, reg.subFunc, buffer, len);

            bool ok = false;
            for (const Received& r : rx) {
                RoamingMessage rsp;
                if (r.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP &&
                    P25Roaming::decode(r.subFunc, r.data.data(), (uint32_t)r.data.size(), rsp) == RoamDecode::OK) {
                    ok = rsp.result == RoamResult::SUCCESS;
                    if (result != nullptr) {
                        *result = rsp.result;
                    }
                    if (flags != nullptr) {
                        *flags = rsp.flags;
                    }
                }
            }

            rx.clear();
            return ok;
        }
        /**
         * @brief Builds a calling serving request from this host.
         * @param function Function.
         * @param source Source SU.
         * @param destUnit Destination SU.
         * @returns SuppDataMessage Request.
         */
        SuppDataMessage request(uint8_t function, const SUID& source, const SUID& destUnit)
        {
            SuppDataMessage msg;
            msg.subFunc = NET_SUBFUNC::ROAM_SD_REQ;
            msg.txnId = 0x700U + (++seq);
            msg.tagSeq = seq;
            msg.tagRfss = rfss;
            msg.source = source;
            msg.destUnit = destUnit;
            msg.function = function;
            msg.targetRole = SuppDataRole::CALLING_SERVING;
            setRequestParams(msg);
            return msg;
        }
        /**
         * @brief Sends a supplementary data message to the FNE.
         * @param msg Message.
         */
        void send(const SuppDataMessage& msg)
        {
            uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
            const uint32_t len = P25RoamingSuppData::encode(msg, buffer, sizeof(buffer));
            REQUIRE(len > 0U);
            fne.receive(link, msg.subFunc, buffer, len);
        }
        /**
         * @brief Answers a request this host received.
         * @param req Received request.
         * @param result Result.
         * @param params Response parameter octets.
         */
        void answer(const SuppDataMessage& req, uint8_t result, const std::vector<uint8_t>& params = std::vector<uint8_t>())
        {
            SuppDataMessage rsp = req;
            rsp.subFunc = NET_SUBFUNC::ROAM_SD_RSP;
            rsp.targetRole = 0U;
            rsp.serving = RfssIdentity();
            rsp.result = result;
            rsp.paramLen = (uint8_t)params.size();
            if (!params.empty()) {
                ::memcpy(rsp.params, params.data(), params.size());
            }
            send(rsp);
        }
        /**
         * @brief Gets the supplementary data messages of one sub-function received so far.
         * @param subFunc Sub-function.
         * @returns std::vector<SuppDataMessage> Messages.
         */
        std::vector<SuppDataMessage> received(uint8_t subFunc) const { return decodeAll(rx, subFunc); }
        /**
         * @brief Gets the single message of one sub-function received so far.
         * @param subFunc Sub-function.
         * @returns SuppDataMessage Message (REQUIREs exactly one).
         */
        SuppDataMessage only(uint8_t subFunc) const
        {
            const std::vector<SuppDataMessage> msgs = received(subFunc);
            REQUIRE(msgs.size() == 1U);
            return msgs[0U];
        }

        SdFne& fne;
        P25RoamingLink link;
        RfssIdentity rfss;
        std::vector<Received> rx;
        uint32_t seq;
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief A roaming capable FNE link of another system into one FNE whose sends the test records and through which
     *  the test injects requests as that system would send them.
     */
    class Probe {
    public:
        /**
         * @brief Initializes a new instance of the Probe class.
         * @param owner FNE the link reaches.
         * @param peerId Link peer ID.
         * @param net WACN ID the far end claims.
         * @param sys System ID the far end claims.
         */
        Probe(SdFne& owner, uint32_t peerId, uint32_t net, uint32_t sys) :
            fne(owner),
            link({ peerId, false }),
            rx(),
            seq(0U)
        {
            fne.mobility.linkUp(link, true, true, net, sys, false);
            fne.links[link.key()] = [this](uint8_t s, const uint8_t* d, uint32_t l) { rx.push_back({ s, std::vector<uint8_t>(d, d + l) }); };
        }
        Probe(const Probe&) = delete;
        Probe& operator=(const Probe&) = delete;

        /**
         * @brief Sends a request asking the FNE for a role, tagged with a serving RFSS of another system.
         * @param function Function.
         * @param role Target role asked of the FNE.
         * @param source Source SU.
         * @param destUnit Destination SU.
         */
        void inject(uint8_t function, uint8_t role, const SUID& source, const SUID& destUnit);

        SdFne& fne;
        P25RoamingLink link;
        std::vector<Received> rx;
        uint32_t seq;
    };

    /**
     * @brief Sends a request to an FNE as if it arrived on one of its links, tagged with a serving RFSS of another system.
     * @param fne FNE.
     * @param link Arrival link.
     * @param txnId Hop transaction ID and tag sequence.
     * @param function Function.
     * @param role Target role asked of the FNE.
     * @param source Source SU.
     * @param destUnit Destination SU.
     */
    void injectOn(SdFne& fne, const P25RoamingLink& link, uint32_t txnId, uint8_t function, uint8_t role, const SUID& source,
        const SUID& destUnit)
    {
        SuppDataMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_SD_REQ;
        msg.txnId = txnId;
        msg.tagSeq = txnId;
        msg.tagRfss = { WACN, 0x13BU, 1U };
        msg.source = source;
        msg.destUnit = destUnit;
        msg.function = function;
        msg.targetRole = role;
        setRequestParams(msg);

        uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
        const uint32_t len = P25RoamingSuppData::encode(msg, buffer, sizeof(buffer));
        REQUIRE(len > 0U);
        fne.receive(link, msg.subFunc, buffer, len);
    }

    /* Sends a request asking the FNE for a role. */

    void Probe::inject(uint8_t function, uint8_t role, const SUID& source, const SUID& destUnit)
    {
        injectOn(fne, link, 0x900U + (++seq), function, role, source, destUnit);
    }

    /**
     * @brief Wires an FNE link: the master sees the other side as a downstream FNE peer, the other side an upstream link.
     * @param master Master FNE.
     * @param peer Peer FNE.
     * @param peerId Peer ID of the link.
     */
    void connect(SdFne& master, SdFne& peer, uint32_t peerId)
    {
        const P25RoamingLink down = { peerId, false };
        const P25RoamingLink up = { peerId, true };
        master.mobility.linkUp(down, true, true, peer.netId, peer.sysId, false);
        peer.mobility.linkUp(up, true, true, master.netId, master.sysId, false);
        master.links[down.key()] = [&peer, up](uint8_t s, const uint8_t* d, uint32_t l) { peer.receive(up, s, d, l); };
        peer.links[up.key()] = [&master, down](uint8_t s, const uint8_t* d, uint32_t l) { master.receive(down, s, d, l); };
    }

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Four systems in a line: S1 ($13B, serving X) - H1 ($911, home of X) - H2 ($222, home of Y and Z) - S2
     *  ($333, serving Y). H1 is the master of S1 and H2; H2 is the master of S2. Z is at H2's own site.
     */
    class Chain {
    public:
        /**
         * @brief Initializes a new instance of the Chain class and registers X at S1 and Y at S2.
         */
        Chain() :
            s1(WACN, 0x13BU),
            h1(WACN, 0x911U),
            h2(WACN, 0x222U),
            s2(WACN, 0x333U),
            hostS1(s1, 1001U),
            hostH2(h2, 3001U),
            hostS2(s2, 4001U)
        {
            g_now = 1000U;
            connect(h1, s1, 5001U);
            connect(h1, h2, 5002U);
            connect(h2, s2, 5003U);
            h1.authorized.insert(X.unitId);
            h2.authorized.insert(Y.unitId);
            h2.authorized.insert(Z.unitId);
            h2.localPeers[Z.unitId] = hostH2.link.peerId;
            REQUIRE(hostS1.registerRoamer(X));
            REQUIRE(hostS2.registerRoamer(Y));
        }

        /**
         * @brief Clears every host's received messages.
         */
        void clear()
        {
            hostS1.rx.clear();
            hostH2.rx.clear();
            hostS2.rx.clear();
        }
        /**
         * @brief Gets the number of transactions open at the destination home and serving FNEs.
         * @returns size_t Transaction count.
         */
        size_t destinationTransactions() const { return FNETestHooks::sdTransactionCount(h2.sd) + FNETestHooks::sdTransactionCount(s2.sd); }

        SdFne s1;
        SdFne h1;
        SdFne h2;
        SdFne s2;
        FakeHost hostS1;
        FakeHost hostH2;
        FakeHost hostS2;
    };

    /**
     * @brief Builds an inhibit requesting system entry.
     * @param netId WACN ID.
     * @param sysId System ID.
     * @returns P25RoamingInhibitSystem Entry.
     */
    P25RoamingInhibitSystem inhibitSystem(uint32_t netId, uint32_t sysId)
    {
        P25RoamingInhibitSystem system;
        system.netId = netId;
        system.sysId = sysId;
        return system;
    }

    /**
     * @brief Loads a system section with an enforced, roaming capable identity of DEE00.222 plus further keys.
     * @param extra Further system keys (YAML).
     * @param[out] config Configuration to load.
     * @returns RoamingConfigLoad::E Load result.
     */
    RoamingConfigLoad::E loadWith(const std::string& extra, P25RoamingConfig& config)
    {
        yaml::Node root;
        REQUIRE(yaml::Parse(root, "systemIdentityEnforcement: true\np25NetId: \"DEE00\"\np25SysId: \"222\"\n" + extra));
        return config.load(root);
    }

    /** @brief Both functions the policy covers. */
    const uint8_t INHIBIT_FUNCTIONS[] = { SuppDataFunction::RADIO_INHIBIT, SuppDataFunction::RADIO_UNINHIBIT };

    /** @brief Every function the p25RoamingInhibitSystems policy covers. */
    const uint8_t GATED_FUNCTIONS[] = { SuppDataFunction::RADIO_INHIBIT, SuppDataFunction::RADIO_UNINHIBIT,
        SuppDataFunction::RADIO_DETACH, SuppDataFunction::INDIV_REGROUP, SuppDataFunction::INDIV_REGROUP_CANCEL,
        SuppDataFunction::RADIO_UNIT_MONITOR };
} // namespace

TEST_CASE("P25 roaming inhibit: a foreign system's inhibit and uninhibit of a home unit are refused by default and accepted when listed",
    "[p25][fne][roaming][sd][inhibit]")
{
    for (uint8_t function : GATED_FUNCTIONS) {
        Chain chain;

        // default: X's home ($911) is not listed at Y's home ($222); refused there with SDE_CALLED_NOT_AUTH, nothing
        //  reaches Y's serving system or its site
        chain.hostS1.send(chain.hostS1.request(function, X, Y));
        const SuppDataMessage refused = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(refused.result == SuppDataResult::SDE_CALLED_NOT_AUTH);
        CHECK(refused.function == function);
        CHECK(rawResult(chain.hostS1.rx) == WIRE_CALLED_NOT_AUTH);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
        CHECK(FNETestHooks::sdTransactionCount(chain.s2.sd) == 0U);
        CHECK(chain.h2.warnings == 1U);

        // positive control, differing only in the list: $911 listed at H2, the same request reaches Y's site and the
        //  site's acknowledgement returns to X
        chain.clear();
        chain.h2.sd.setInhibitSystems({ inhibitSystem(WACN, 0x911U) });
        chain.hostS1.send(chain.hostS1.request(function, X, Y));
        const SuppDataMessage delivered = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);
        CHECK(delivered.function == function);
        CHECK(delivered.targetRole == SuppDataRole::CALLED_SERVING);
        CHECK(delivered.source == X);
        CHECK(delivered.destUnit == Y);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_RSP).empty());
        chain.hostS2.answer(delivered, SuppDataResult::SUCCESS, successParams(function));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
        CHECK(chain.h2.warnings == 1U);
    }
}

TEST_CASE("P25 roaming inhibit: listing another system does not accept this one", "[p25][fne][roaming][sd][inhibit]")
{
    for (uint8_t function : GATED_FUNCTIONS) {
        Chain chain;

        // $13B (X's serving system, reached over the same link) and $444 are listed, X's home $911 is not
        chain.h2.sd.setInhibitSystems({ inhibitSystem(WACN, 0x13BU), inhibitSystem(WACN, 0x444U) });
        chain.hostS1.send(chain.hostS1.request(function, X, Y));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_CALLED_NOT_AUTH);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());

        // positive control: adding $911 to the same list accepts it
        chain.clear();
        chain.h2.sd.setInhibitSystems({ inhibitSystem(WACN, 0x13BU), inhibitSystem(WACN, 0x444U), inhibitSystem(WACN, 0x911U) });
        chain.hostS1.send(chain.hostS1.request(function, X, Y));
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ).function == function);

        // a later empty list refuses again
        chain.clear();
        chain.h2.sd.setInhibitSystems({});
        chain.hostS1.send(chain.hostS1.request(function, X, Y));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_CALLED_NOT_AUTH);
    }
}

TEST_CASE("P25 roaming inhibit: a listed system is accepted only on the link toward it", "[p25][fne][roaming][sd][inhibit]")
{
    for (uint8_t function : GATED_FUNCTIONS) {
        Chain chain;
        chain.h2.sd.setInhibitSystems({ inhibitSystem(WACN, 0x911U) });

        // a link of system $444 claims a requester of the listed system $911; H2's link toward $911 is the one to H1
        Probe rogue(chain.h2, 5009U, WACN, 0x444U);
        rogue.inject(function, SuppDataRole::CALLED_HOME, X, Y);
        const std::vector<SuppDataMessage> refused = decodeAll(rogue.rx, NET_SUBFUNC::ROAM_SD_RSP);
        REQUIRE(refused.size() == 1U);
        CHECK(refused[0U].result == SuppDataResult::SDE_CALLED_NOT_AUTH);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());

        // positive control, differing only in the arrival link: the same request on H2's link toward $911 (to H1) is
        //  forwarded to Y's site
        injectOn(chain.h2, P25RoamingLink{ 5002U, true }, 0xB01U, function, SuppDataRole::CALLED_HOME, X, Y);
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ).function == function);
    }
}

TEST_CASE("P25 roaming inhibit: a request naming a home unit as its source but skipping its calling home is refused",
    "[p25][fne][roaming][sd][inhibit]")
{
    Chain chain;
    chain.h2.sd.setInhibitSystems({ inhibitSystem(WACN, 0x911U), inhibitSystem(WACN, 0x222U) });
    Probe probe(chain.h2, 5010U, WACN, 0x444U);

    // another system names Z (a unit of $222) as the source and asks H2 directly for the destination home role;
    //  listing $222 itself grants nothing
    probe.inject(SuppDataFunction::RADIO_INHIBIT, SuppDataRole::CALLED_HOME, Z, Y);
    const std::vector<SuppDataMessage> refused = decodeAll(probe.rx, NET_SUBFUNC::ROAM_SD_RSP);
    REQUIRE(refused.size() == 1U);
    CHECK(refused[0U].result == SuppDataResult::SDE_CALLED_NOT_AUTH);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());

    // a call alert of the same shape is refused too, with the same answer: an FNE link never speaks for this system as
    //  the calling home of one of its units (P25RoamingSuppDataBinding_Tests holds the positive controls)
    probe.rx.clear();
    probe.inject(SuppDataFunction::CALL_ALERT, SuppDataRole::CALLED_HOME, Z, Y);
    const std::vector<SuppDataMessage> alert = decodeAll(probe.rx, NET_SUBFUNC::ROAM_SD_RSP);
    REQUIRE(alert.size() == 1U);
    CHECK(alert[0U].result == SuppDataResult::SDE_CALLED_NOT_AUTH);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
}

TEST_CASE("P25 roaming inhibit: an own unit's inhibit and uninhibit are unaffected with and without the list",
    "[p25][fne][roaming][sd][inhibit]")
{
    for (uint8_t function : GATED_FUNCTIONS) {
        for (bool listed : { false, true }) {
            Chain chain;
            if (listed) {
                chain.h2.sd.setInhibitSystems({ inhibitSystem(WACN, 0x911U) });
            }

            // Z at its home site (system $222) inhibits Y, a unit of the same system roaming at $333
            chain.hostH2.send(chain.hostH2.request(function, Z, Y));
            const SuppDataMessage delivered = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);
            CHECK(delivered.function == function);
            CHECK(delivered.source == Z);
            chain.hostS2.answer(delivered, SuppDataResult::SUCCESS, successParams(function));
            CHECK(chain.hostH2.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
            CHECK(chain.h2.warnings == 0U);
        }
    }
}

TEST_CASE("P25 roaming inhibit: other unit functions from a foreign system are unaffected", "[p25][fne][roaming][sd][inhibit]")
{
    struct Case {
        uint8_t function;
        std::vector<uint8_t> req;
        std::vector<uint8_t> rsp;
    };
    const std::vector<Case> cases = {
        { SuppDataFunction::CALL_ALERT, {}, {} },
        { SuppDataFunction::STATUS_UPDATE, { 0x12U, 0x34U }, {} },
        { SuppDataFunction::STATUS_QUERY, {}, { 0x05U, 0x06U } },
        { SuppDataFunction::SHORT_MESSAGE, { 0x00U, 0x2AU }, {} },
        { SuppDataFunction::RADIO_CHECK, {}, {} }
    };

    // no list: the inhibit policy refuses X's inhibit, but every other function from X reaches Y and is answered
    Chain chain;
    for (const Case& c : cases) {
        chain.clear();
        SuppDataMessage req = chain.hostS1.request(c.function, X, Y);
        req.paramLen = (uint8_t)c.req.size();
        if (!c.req.empty()) {
            ::memcpy(req.params, c.req.data(), c.req.size());
        }
        chain.hostS1.send(req);
        const SuppDataMessage delivered = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);
        CHECK(delivered.function == c.function);
        chain.hostS2.answer(delivered, SuppDataResult::SUCCESS, c.rsp);
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
    }

    CHECK(chain.h2.warnings == 0U);
}

TEST_CASE("P25 roaming inhibit: the serving system delivers a roamer's inhibit and uninhibit only from its home",
    "[p25][fne][roaming][sd][inhibit]")
{
    for (uint8_t function : GATED_FUNCTIONS) {
        Chain chain;

        // a link of system $911 (not Y's home) asks S2 for the destination serving role of Y
        Probe other(chain.s2, 5011U, WACN, 0x911U);
        other.inject(function, SuppDataRole::CALLED_SERVING, X, Y);
        const std::vector<SuppDataMessage> refused = decodeAll(other.rx, NET_SUBFUNC::ROAM_SD_RSP);
        REQUIRE(refused.size() == 1U);
        CHECK(refused[0U].result == SuppDataResult::SDE_SU_NR_AT_SERVING);
        CHECK(rawResult(other.rx) == WIRE_SU_NR_AT_SERVING);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
        CHECK(FNETestHooks::sdTransactionCount(chain.s2.sd) == 0U);
        CHECK(chain.s2.warnings == 1U);

        // positive control, differing only in the arrival link: the same request on S2's link to H2 (Y's home, where
        //  Y's Serving Registration went) is delivered to Y's site
        injectOn(chain.s2, P25RoamingLink{ 5003U, true }, 0xA01U, function, SuppDataRole::CALLED_SERVING, X, Y);
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ).function == function);
        CHECK(chain.s2.warnings == 1U);
    }
}

TEST_CASE("P25 roaming inhibit: the serving system delivers other functions for a roamer only from a link of its home",
    "[p25][fne][roaming][sd][inhibit]")
{
    // other functions are bound by the link rule to a link that speaks for the roamer's home system, not to the
    //  roamer's home link itself as r-inh and r-uinh are
    Chain chain;
    Probe other(chain.s2, 5011U, WACN, 0x911U);
    other.inject(SuppDataFunction::RADIO_CHECK, SuppDataRole::CALLED_SERVING, X, Y);
    const std::vector<SuppDataMessage> refused = decodeAll(other.rx, NET_SUBFUNC::ROAM_SD_RSP);
    REQUIRE(refused.size() == 1U);
    CHECK(refused[0U].result == SuppDataResult::SDE_SU_NR_AT_SERVING);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
    CHECK(chain.s2.warnings == 1U);

    // positive control, differing only in the arrival link: the same request on S2's link to H2 is delivered
    injectOn(chain.s2, P25RoamingLink{ 5003U, true }, 0xA01U, SuppDataFunction::RADIO_CHECK, SuppDataRole::CALLED_SERVING, X, Y);
    CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ).function == SuppDataFunction::RADIO_CHECK);
    CHECK(chain.s2.warnings == 1U);
}

TEST_CASE("P25 roaming inhibit: the configuration loader validates p25RoamingInhibitSystems", "[p25][fne][roaming][config][inhibit]")
{
    SECTION("Valid") {
        P25RoamingConfig config;
        REQUIRE(loadWith("p25RoamingInhibitSystems:\n  - netId: \"DEE00\"\n    sysId: \"911\"\n  - netId: \"0x1\"\n    sysId: \"FFF\"\n"
            "  - netId: \"DEE00\"\n    sysId: \"222\"\n", config) == RoamingConfigLoad::OK);
        REQUIRE(config.inhibitSystems().size() == 3U);
        CHECK(config.inhibitSystems()[0U].netId == 0xDEE00U);
        CHECK(config.inhibitSystems()[0U].sysId == 0x911U);
        CHECK(config.inhibitSystems()[1U].netId == 0x1U);
        CHECK(config.inhibitSystems()[1U].sysId == 0xFFFU);
        CHECK(config.inhibitSystemAllowed(0xDEE00U, 0x911U));
        CHECK(config.inhibitSystemAllowed(0x1U, 0xFFFU));
        CHECK_FALSE(config.inhibitSystemAllowed(0xDEE00U, 0x912U));

        // this system listed: accepted, but grants nothing
        CHECK_FALSE(config.inhibitSystemAllowed(0xDEE00U, 0x222U));
    }

    SECTION("Absent") {
        P25RoamingConfig config;
        REQUIRE(loadWith("", config) == RoamingConfigLoad::OK);
        CHECK(config.inhibitSystems().empty());
        CHECK_FALSE(config.inhibitSystemAllowed(0xDEE00U, 0x911U));
    }

    SECTION("Out_Of_Range_Or_Malformed") {
        // positive control for each entry below: one well formed entry loads
        P25RoamingConfig control;
        REQUIRE(loadWith("p25RoamingInhibitSystems:\n  - netId: \"FFFFF\"\n    sysId: \"1\"\n", control) == RoamingConfigLoad::OK);

        const char* entries[] = {
            "  - netId: \"100000\"\n    sysId: \"1\"\n",               // WACN ID wider than 20 bits
            "  - netId: \"FFFFF\"\n    sysId: \"1000\"\n",             // System ID wider than 12 bits
            "  - netId: \"0\"\n    sysId: \"1\"\n",                    // WACN ID 0
            "  - netId: \"FFFFF\"\n    sysId: \"0\"\n",                // System ID 0
            "  - netId: \"BEE10\"\n    sysId: \"1\"\n",                // protected WACN range
            "  - netId: \"DEEZZ\"\n    sysId: \"1\"\n",                // not hexadecimal
            "  - netId: \"FFFFF\"\n",                                  // System ID missing
            "  - \"FFFFF.001\"\n"                                      // entry not a map
        };
        for (const char* entry : entries) {
            P25RoamingConfig config;
            CHECK(loadWith(std::string("p25RoamingInhibitSystems:\n") + entry, config) == RoamingConfigLoad::INVALID_INHIBIT_SYSTEMS);
            CHECK(config.inhibitSystems().empty());
            CHECK_FALSE(config.enabled());
        }

        P25RoamingConfig scalar;
        CHECK(loadWith("p25RoamingInhibitSystems: \"DEE00.911\"\n", scalar) == RoamingConfigLoad::INVALID_INHIBIT_SYSTEMS);
    }

    SECTION("Duplicate") {
        P25RoamingConfig config;
        CHECK(loadWith("p25RoamingInhibitSystems:\n  - netId: \"DEE00\"\n    sysId: \"911\"\n  - netId: \"0xDEE00\"\n    sysId: \"911\"\n",
            config) == RoamingConfigLoad::INVALID_INHIBIT_SYSTEMS);

        // positive control: two different systems
        P25RoamingConfig control;
        CHECK(loadWith("p25RoamingInhibitSystems:\n  - netId: \"DEE00\"\n    sysId: \"911\"\n  - netId: \"DEE00\"\n    sysId: \"912\"\n",
            control) == RoamingConfigLoad::OK);
    }

    SECTION("Not_Read_Without_Roaming") {
        // a System ID of 0 disables roaming; the key is then not read, as the other roaming lists
        yaml::Node root;
        REQUIRE(yaml::Parse(root, std::string("systemIdentityEnforcement: true\np25NetId: \"DEE00\"\np25SysId: \"0\"\n"
            "p25RoamingInhibitSystems:\n  - netId: \"0\"\n    sysId: \"0\"\n")));
        P25RoamingConfig config;
        CHECK(config.load(root) == RoamingConfigLoad::OK);
        CHECK(config.inhibitSystems().empty());
    }

    SECTION("Direct_Setter") {
        P25RoamingConfig config;
        CHECK_FALSE(config.setInhibitSystems({ inhibitSystem(WACN, 0x911U) }));         // roaming not enabled
        REQUIRE(config.set(WACN, 0x222U, ROAM_DEFAULT_EXPIRES));
        CHECK(config.setInhibitSystems({ inhibitSystem(WACN, 0x911U) }));
        CHECK_FALSE(config.setInhibitSystems({ inhibitSystem(WACN, 0x911U), inhibitSystem(WACN, 0x911U) }));
        CHECK_FALSE(config.setInhibitSystems({ inhibitSystem(0xBEE00U, 0x1U) }));
        CHECK_FALSE(config.setInhibitSystems({ inhibitSystem(WACN, 0x0U) }));
        REQUIRE(config.inhibitSystems().size() == 1U);
        CHECK(config.inhibitSystemAllowed(WACN, 0x911U));

        // set() starts a fresh configuration
        REQUIRE(config.set(WACN, 0x222U, ROAM_DEFAULT_EXPIRES));
        CHECK(config.inhibitSystems().empty());
    }
}

TEST_CASE("P25 roaming inhibit: the configuration loader validates p25RoamingOperatorPeers", "[p25][fne][roaming][config][inhibit]")
{
    SECTION("Valid") {
        P25RoamingConfig config;
        REQUIRE(loadWith("p25RoamingOperatorPeers:\n  - 1001\n  - 999999999\n  - 1\n", config) == RoamingConfigLoad::OK);
        CHECK(config.operatorPeers() == std::vector<uint32_t>{ 1001U, 999999999U, 1U });
    }

    SECTION("Absent") {
        P25RoamingConfig config;
        REQUIRE(loadWith("", config) == RoamingConfigLoad::OK);
        CHECK(config.operatorPeers().empty());
    }

    SECTION("Out_Of_Range_Or_Malformed") {
        // positive control for each entry below: one well formed entry loads
        P25RoamingConfig control;
        REQUIRE(loadWith("p25RoamingOperatorPeers:\n  - 9000100\n", control) == RoamingConfigLoad::OK);

        const char* entries[] = {
            "  - 0\n",                                                  // peer ID 0
            "  - 1000000000\n",                                         // wider than nine digits
            "  - -5\n",                                                 // negative
            "  - 0x3E9\n",                                              // not decimal
            "  - abc\n",                                                // not a number
            "  - peerId: 1001\n"                                        // entry not a scalar
        };
        for (const char* entry : entries) {
            INFO(entry);
            P25RoamingConfig config;
            CHECK(loadWith(std::string("p25RoamingOperatorPeers:\n") + entry, config) == RoamingConfigLoad::INVALID_OPERATOR_PEERS);
            CHECK(config.operatorPeers().empty());
            CHECK_FALSE(config.enabled());
        }

        P25RoamingConfig scalar;
        CHECK(loadWith("p25RoamingOperatorPeers: 1001\n", scalar) == RoamingConfigLoad::INVALID_OPERATOR_PEERS);
    }

    SECTION("Duplicate") {
        P25RoamingConfig config;
        CHECK(loadWith("p25RoamingOperatorPeers:\n  - 1001\n  - 1001\n", config) == RoamingConfigLoad::INVALID_OPERATOR_PEERS);

        // positive control: two different peers
        P25RoamingConfig control;
        CHECK(loadWith("p25RoamingOperatorPeers:\n  - 1001\n  - 1002\n", control) == RoamingConfigLoad::OK);
    }

    SECTION("Not_Read_Without_Roaming") {
        yaml::Node root;
        REQUIRE(yaml::Parse(root, std::string("systemIdentityEnforcement: true\np25NetId: \"DEE00\"\np25SysId: \"0\"\n"
            "p25RoamingOperatorPeers:\n  - 0\n")));
        P25RoamingConfig config;
        CHECK(config.load(root) == RoamingConfigLoad::OK);
        CHECK(config.operatorPeers().empty());
    }

    SECTION("Direct_Setter") {
        P25RoamingConfig config;
        CHECK_FALSE(config.setOperatorPeers({ 1001U }));                                 // roaming not enabled
        REQUIRE(config.set(WACN, 0x222U, ROAM_DEFAULT_EXPIRES));
        CHECK(config.setOperatorPeers({ 1001U }));
        CHECK_FALSE(config.setOperatorPeers({ 1001U, 1001U }));
        CHECK_FALSE(config.setOperatorPeers({ 0U }));
        CHECK_FALSE(config.setOperatorPeers({ 1000000000U }));
        CHECK(config.operatorPeers() == std::vector<uint32_t>{ 1001U });

        // set() starts a fresh configuration
        REQUIRE(config.set(WACN, 0x222U, ROAM_DEFAULT_EXPIRES));
        CHECK(config.operatorPeers().empty());
    }
}

// ---------------------------------------------------------------------------
//  Inhibit trunking blocks across a roaming link (TagP25Data)
// ---------------------------------------------------------------------------

namespace {
    const uint32_t TSDU_SITE_A = 1001U;                                             // roaming-capable host
    const uint32_t TSDU_SITE_B = 1002U;                                             // roaming-capable host
    const uint32_t TSDU_LINK_911 = 3001U;                                           // FNE link to DEE00.911
    const uint32_t TSDU_LINK_912 = 3002U;                                           // FNE link to DEE00.912
    const uint32_t TSDU_OWN = 2001U;                                                // unit of DEE00.13B, at site B
    const uint32_t TSDU_ROAMER = 0x00235BU;                                         // unit of DEE00.911, at site A
    const uint32_t TSDU_FOREIGN = 0x002400U;                                        // unit of the sending system

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Socket-free FNE of DEE00.13B with two roaming-capable sites and FNE links to DEE00.911 and DEE00.912.
     */
    class TsduFne {
    public:
        /**
         * @brief Initializes a new instance of the TsduFne class.
         * @param inhibitSystems Systems listed in p25RoamingInhibitSystems.
         */
        explicit TsduFne(const std::vector<P25RoamingInhibitSystem>& inhibitSystems) :
            configFile("fne-test.yml"),
            host(configFile),
            radios("", 0U, true, false),
            talkgroups("", 0U, true, false),
            peers("", 0U, true, false),
            traffic(&host, "127.0.0.1", 62041U, 999999U, "test-password", "test-fne",
                false, false, false, false, true, true, true, true, true,
                0U, false, true, true, true, 5U, 10U, 2U),
            metadata(&host, &traffic, "127.0.0.1", 62042U, 2U)
        {
            traffic.setLookups(&radios, nullptr, &talkgroups, &peers, nullptr, nullptr);

            P25RoamingConfig config;
            REQUIRE(config.set(WACN, 0x13BU, ROAM_DEFAULT_EXPIRES));
            REQUIRE(config.setInhibitSystems(inhibitSystems));
            traffic.setP25RoamingConfig(config);
            FNETestHooks::setDisallowRadioMonitor(traffic, false);

            FNETestHooks::addPeer(traffic, TSDU_SITE_A, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
            FNETestHooks::addPeer(traffic, TSDU_SITE_B, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
            FNETestHooks::addPeer(traffic, TSDU_LINK_911, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
            FNETestHooks::addPeer(traffic, TSDU_LINK_912, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
            FNETestHooks::roamingLinkUp(traffic, TSDU_SITE_A, false, false, WACN, 0x13BU);
            FNETestHooks::roamingLinkUp(traffic, TSDU_SITE_B, false, false, WACN, 0x13BU);
            FNETestHooks::roamingLinkUp(traffic, TSDU_LINK_911, false, true, WACN, 0x911U);
            FNETestHooks::roamingLinkUp(traffic, TSDU_LINK_912, false, true, WACN, 0x912U);
            radios.addEntry(TSDU_OWN, true, "own unit");
            FNETestHooks::registerP25Unit(traffic, TSDU_SITE_B, TSDU_OWN);
            FNETestHooks::registerSuidUnit(traffic, TSDU_SITE_A, SUID{ WACN, 0x911U, TSDU_ROAMER });
        }
        /**
         * @brief Finalizes a instance of the TsduFne class.
         */
        ~TsduFne()
        {
            FNETestHooks::clearPeerWriteCapture(traffic);
            FNETestHooks::clearPeers(traffic);
        }
        TsduFne(const TsduFne&) = delete;
        TsduFne& operator=(const TsduFne&) = delete;

        /**
         * @brief Processes a P25 network message from a peer and lists the peers it was written to.
         * @param message Message bytes.
         * @param peerId Arrival peer ID.
         * @param streamId Stream ID.
         * @returns std::set<uint32_t> Peers sent a P25 message.
         */
        std::set<uint32_t> run(const std::vector<uint8_t>& message, uint32_t peerId, uint32_t streamId)
        {
            std::vector<FNETestHooks::PeerWrite> writes;
            FNETestHooks::capturePeerWriteData(traffic, writes);
            FNETestHooks::processP25Frame(traffic, message, peerId, streamId);
            FNETestHooks::clearPeerWriteCapture(traffic);

            std::set<uint32_t> out;
            for (const FNETestHooks::PeerWrite& write : writes) {
                if (write.data.size() >= 24U && ::memcmp(write.data.data(), "P25D", 4U) == 0)
                    out.insert(write.peerId);
            }
            return out;
        }

        std::string configFile;
        HostFNE host;
        lookups::RadioIdLookup radios;
        lookups::TalkgroupRulesLookup talkgroups;
        lookups::PeerListLookup peers;
        network::TrafficNetwork traffic;
        network::MetadataNetwork metadata;
    };

    /**
     * @brief Builds a P25 network TSDU message carrying a trunking block.
     * @param tsbk Trunking block (source and target already set).
     * @param srcId Header source address.
     * @param dstId Header target address.
     * @param netId Header WACN ID.
     * @param sysId Header System ID.
     * @param partyFlags Source/destination home identity flags.
     * @returns std::vector<uint8_t> Message bytes.
     */
    std::vector<uint8_t> tsduMessage(p25::lc::TSBK& tsbk, uint32_t srcId, uint32_t dstId, uint32_t netId, uint32_t sysId, uint8_t partyFlags)
    {
        using namespace p25::defines;

        tsbk.setLastBlock(true);

        uint8_t data[P25_TSDU_FRAME_LENGTH_BYTES];
        ::memset(data, 0x00U, P25_TSDU_FRAME_LENGTH_BYTES);
        p25::Sync::addP25Sync(data);
        tsbk.encode(data);
        p25::P25Utils::addStatusBits(data, P25_TSDU_FRAME_LENGTH_BYTES, false, true);
        p25::P25Utils::setStatusBitsStartIdle(data);

        std::vector<uint8_t> message(24U + P25_TSDU_FRAME_LENGTH_BYTES, 0x00U);
        ::memcpy(message.data(), "P25D", 4U);
        message[4U] = tsbk.getLCO();
        SET_UINT24(srcId, message.data(), 5U);
        SET_UINT24(dstId, message.data(), 8U);
        SET_UINT16(sysId, message.data(), 11U);
        message[14U] = partyFlags;
        message[15U] = tsbk.getMFId();
        SET_UINT24(netId, message.data(), 16U);
        message[22U] = DUID::TSDU;
        message[23U] = P25_TSDU_FRAME_LENGTH_BYTES;
        ::memcpy(message.data() + 24U, data, P25_TSDU_FRAME_LENGTH_BYTES);
        return message;
    }

    /**
     * @brief Builds a P25 network TSDU message carrying an extended function trunking block.
     * @param function Extended function.
     * @param srcId Source (argument) address.
     * @param dstId Target address.
     * @param netId Header WACN ID.
     * @param sysId Header System ID.
     * @param partyFlags Source/destination home identity flags.
     * @returns std::vector<uint8_t> Message bytes.
     */
    std::vector<uint8_t> extFunction(uint32_t function, uint32_t srcId, uint32_t dstId, uint32_t netId, uint32_t sysId, uint8_t partyFlags)
    {
        p25::lc::tsbk::IOSP_EXT_FNCT tsbk;
        tsbk.setExtendedFunction(function);
        tsbk.setSrcId(srcId);
        tsbk.setDstId(dstId);
        return tsduMessage(tsbk, srcId, dstId, netId, sysId, partyFlags);
    }

    /**
     * @brief Builds a P25 network TSDU message carrying a radio unit monitor command trunking block.
     * @param srcId Source address.
     * @param dstId Target (monitored) address.
     * @param netId Header WACN ID.
     * @param sysId Header System ID.
     * @param partyFlags Source/destination home identity flags.
     * @returns std::vector<uint8_t> Message bytes.
     */
    std::vector<uint8_t> radioMonitor(uint32_t srcId, uint32_t dstId, uint32_t netId, uint32_t sysId, uint8_t partyFlags)
    {
        p25::lc::tsbk::IOSP_RAD_MON tsbk;
        tsbk.setSrcId(srcId);
        tsbk.setDstId(dstId);
        return tsduMessage(tsbk, srcId, dstId, netId, sysId, partyFlags);
    }

    /** @brief Both extended functions the policy covers. */
    const uint32_t INHIBIT_EXT_FUNCTIONS[] = { p25::defines::ExtendedFunctions::INHIBIT, p25::defines::ExtendedFunctions::UNINHIBIT };

    /** @brief The other extended functions that command a radio, which the policy covers on the trunking block path. */
    const uint32_t COMMAND_EXT_FUNCTIONS[] = { p25::defines::ExtendedFunctions::DETACH, p25::defines::ExtendedFunctions::DYN_REGRP_REQ,
        p25::defines::ExtendedFunctions::DYN_REGRP_CANCEL, p25::defines::ExtendedFunctions::DYN_REGRP_LOCK,
        p25::defines::ExtendedFunctions::DYN_REGRP_UNLOCK, p25::defines::ExtendedFunctions::HARRIS_INHIBIT,
        p25::defines::ExtendedFunctions::HARRIS_UNINHIBIT };
} // namespace

TEST_CASE("P25 roaming inhibit: an inhibit block from another system naming an own unit reaches the sites only when listed",
    "[p25][fne][roaming][traffic][inhibit]")
{
    using namespace p25::defines;

    for (uint32_t function : INHIBIT_EXT_FUNCTIONS) {
        uint32_t stream = 0x3100U + function;

        // a unit of $911 (unflagged from its own link) inhibits our unit (flagged with this system's identity)
        const std::vector<uint8_t> fromUnit = extFunction(function, TSDU_FOREIGN, TSDU_OWN, WACN, 0x13BU, network::NET_CTRL_DST_SUID);
        // a console of $911 named by a system address
        const std::vector<uint8_t> fromConsole = extFunction(function, WUID_FNE, TSDU_OWN, WACN, 0x13BU, network::NET_CTRL_DST_SUID);

        {
            // default: dropped, not repeated to any site
            TsduFne fne({});
            CHECK(fne.run(fromUnit, TSDU_LINK_911, ++stream).empty());
            CHECK(fne.run(fromConsole, TSDU_LINK_911, ++stream).empty());
        }

        {
            // listed: delivered to the unit's site (positive control differing only in the list)
            TsduFne fne({ inhibitSystem(WACN, 0x911U) });
            CHECK(fne.run(fromUnit, TSDU_LINK_911, ++stream).count(TSDU_SITE_B) == 1U);
            CHECK(fne.run(fromConsole, TSDU_LINK_911, ++stream).count(TSDU_SITE_B) == 1U);

            // another listed system's link does not carry $911's acceptance: from $912 the requester is $912
            CHECK(fne.run(fromUnit, TSDU_LINK_912, ++stream).empty());

            // a unit address naming one of our units cannot come from another system
            const std::vector<uint8_t> spoofed = extFunction(function, TSDU_OWN + 1U, TSDU_OWN, WACN, 0x13BU,
                network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID);
            CHECK(fne.run(spoofed, TSDU_LINK_911, ++stream).empty());
        }

        {
            // listing only $912 does not accept $911
            TsduFne fne({ inhibitSystem(WACN, 0x912U) });
            CHECK(fne.run(fromUnit, TSDU_LINK_911, ++stream).empty());
            CHECK(fne.run(fromUnit, TSDU_LINK_912, ++stream).count(TSDU_SITE_B) == 1U);
        }
    }
}

TEST_CASE("P25 roaming inhibit: an inhibit block from an own site is unaffected", "[p25][fne][roaming][traffic][inhibit]")
{
    for (uint32_t function : INHIBIT_EXT_FUNCTIONS) {
        uint32_t stream = 0x3200U + function;
        const std::vector<uint8_t> local = extFunction(function, p25::defines::WUID_FNE, TSDU_OWN, WACN, 0x13BU, 0U);

        TsduFne unlisted({});
        CHECK(unlisted.run(local, TSDU_SITE_A, ++stream).count(TSDU_SITE_B) == 1U);
        TsduFne listed({ inhibitSystem(WACN, 0x911U) });
        CHECK(listed.run(local, TSDU_SITE_A, ++stream).count(TSDU_SITE_B) == 1U);
    }
}

TEST_CASE("P25 roaming inhibit: an inhibit block for a roamer is delivered only from the roamer's home link",
    "[p25][fne][roaming][traffic][inhibit]")
{
    for (uint32_t function : INHIBIT_EXT_FUNCTIONS) {
        uint32_t stream = 0x3300U + function;
        TsduFne fne({});

        // a console of another system ($912) names the roamer of $911 served at site A
        const std::vector<uint8_t> block = extFunction(function, p25::defines::WUID_FNE, TSDU_ROAMER, WACN, 0x911U, network::NET_CTRL_DST_SUID);
        CHECK(fne.run(block, TSDU_LINK_912, ++stream).empty());

        // positive control, differing only in the arrival link: from the roamer's home ($911) it reaches site A
        CHECK(fne.run(block, TSDU_LINK_911, ++stream).count(TSDU_SITE_A) == 1U);
    }
}

TEST_CASE("P25 roaming inhibit: a detach, regroup or monitor block from another system naming an own unit reaches the sites only when listed",
    "[p25][fne][roaming][traffic][inhibit]")
{
    std::vector<std::vector<uint8_t>> blocks;
    for (uint32_t function : COMMAND_EXT_FUNCTIONS) {
        blocks.push_back(extFunction(function, p25::defines::WUID_FNE, TSDU_OWN, WACN, 0x13BU, network::NET_CTRL_DST_SUID));
    }
    blocks.push_back(radioMonitor(TSDU_FOREIGN, TSDU_OWN, WACN, 0x13BU, network::NET_CTRL_DST_SUID));

    uint32_t stream = 0x3400U;
    for (const std::vector<uint8_t>& block : blocks) {
        TsduFne unlisted({});
        CHECK(unlisted.run(block, TSDU_LINK_911, ++stream).empty());

        // positive control differing only in the list; another listed system's link does not carry $911's acceptance
        TsduFne listed({ inhibitSystem(WACN, 0x911U) });
        CHECK(listed.run(block, TSDU_LINK_911, ++stream).count(TSDU_SITE_B) == 1U);
        CHECK(listed.run(block, TSDU_LINK_912, ++stream).empty());

        // from this system's own site the list is not consulted
        std::vector<uint8_t> local = block;
        local[14U] = 0U;
        CHECK(unlisted.run(local, TSDU_SITE_A, ++stream).count(TSDU_SITE_B) == 1U);
    }
}

TEST_CASE("P25 roaming inhibit: a detach, regroup or monitor block for a roamer is delivered only from the roamer's home link",
    "[p25][fne][roaming][traffic][inhibit]")
{
    std::vector<std::vector<uint8_t>> blocks;
    for (uint32_t function : COMMAND_EXT_FUNCTIONS) {
        blocks.push_back(extFunction(function, p25::defines::WUID_FNE, TSDU_ROAMER, WACN, 0x911U, network::NET_CTRL_DST_SUID));
    }
    blocks.push_back(radioMonitor(p25::defines::WUID_FNE, TSDU_ROAMER, WACN, 0x911U, network::NET_CTRL_DST_SUID));

    uint32_t stream = 0x3500U;
    for (const std::vector<uint8_t>& block : blocks) {
        TsduFne fne({});
        CHECK(fne.run(block, TSDU_LINK_912, ++stream).empty());
        CHECK(fne.run(block, TSDU_LINK_911, ++stream).count(TSDU_SITE_A) == 1U);
    }
}

TEST_CASE("P25 roaming inhibit: a radio check block and acknowledgements from another system are not covered by the list",
    "[p25][fne][roaming][traffic][inhibit]")
{
    using namespace p25::defines;

    // radio check of an own unit by another system's console: delivered with or without the list
    const std::vector<uint8_t> check = extFunction(ExtendedFunctions::CHECK, WUID_FNE, TSDU_OWN, WACN, 0x13BU, network::NET_CTRL_DST_SUID);
    TsduFne unlisted({});
    CHECK(unlisted.run(check, TSDU_LINK_911, 0x3600U).count(TSDU_SITE_B) == 1U);

    // an acknowledgement is routed the same whether or not the sending system is listed
    const uint32_t acks[] = { ExtendedFunctions::CHECK_ACK, ExtendedFunctions::INHIBIT_ACK, ExtendedFunctions::UNINHIBIT_ACK,
        ExtendedFunctions::DYN_REGRP_REQ_ACK, ExtendedFunctions::DYN_REGRP_CANCEL_ACK, ExtendedFunctions::DYN_REGRP_LOCK_ACK,
        ExtendedFunctions::DYN_REGRP_UNLOCK_ACK };
    uint32_t stream = 0x3610U;
    for (uint32_t function : acks) {
        const std::vector<uint8_t> ack = extFunction(function, TSDU_OWN, TSDU_OWN + 7U, WACN, 0x13BU, network::NET_CTRL_DST_SUID);
        TsduFne a({});
        TsduFne b({ inhibitSystem(WACN, 0x911U) });
        CHECK(a.run(ack, TSDU_LINK_911, ++stream) == b.run(ack, TSDU_LINK_911, ++stream));
    }
}

TEST_CASE("P25 roaming inhibit: an inhibit block for an own unit is recorded at the home, and only its uninhibit acknowledgement clears it",
    "[p25][fne][roaming][traffic][inhibit]")
{
    using namespace p25::defines;

    uint32_t stream = 0x3400U;
    const std::vector<uint8_t> inhibit = extFunction(ExtendedFunctions::INHIBIT, WUID_FNE, TSDU_OWN, WACN, 0x13BU, 0U);
    const std::vector<uint8_t> uninhibit = extFunction(ExtendedFunctions::UNINHIBIT, WUID_FNE, TSDU_OWN, WACN, 0x13BU, 0U);
    const std::vector<uint8_t> uninhibitAck = extFunction(ExtendedFunctions::UNINHIBIT_ACK, WUID_FNE, TSDU_OWN, WACN, 0x13BU, 0U);
    const std::vector<uint8_t> inhibitAck = extFunction(ExtendedFunctions::INHIBIT_ACK, WUID_FNE, TSDU_OWN, WACN, 0x13BU, 0U);

    {
        // the command from a site's console is recorded as it passes, before any acknowledgement (TIA-102.AABD-B 13.3)
        TsduFne fne({});
        CHECK_FALSE(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_OWN));
        CHECK(fne.run(inhibit, TSDU_SITE_A, ++stream).count(TSDU_SITE_B) == 1U);
        CHECK(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_OWN));
        fne.run(inhibitAck, TSDU_SITE_B, ++stream);
        CHECK(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_OWN));

        // an uninhibit command leaves the unit a normal unit with the uninhibit pending, as the FNE does not see the
        //  end of the site's retries (TIA-102.AABD-B 13.4, 13.4.1); its acknowledgement clears the record
        fne.run(uninhibit, TSDU_SITE_A, ++stream);
        CHECK_FALSE(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_OWN));
        CHECK(fne.traffic.roaming()->isUninhibitPending(TSDU_OWN));
        fne.run(uninhibitAck, TSDU_SITE_B, ++stream);
        CHECK_FALSE(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_OWN));
        CHECK_FALSE(fne.traffic.roaming()->isUninhibitPending(TSDU_OWN));

        // the FNE's own uninhibit command (REST) is held pending the same way, and a new inhibit replaces it
        std::vector<FNETestHooks::PeerWrite> uninhibitWrites;
        FNETestHooks::capturePeerWriteData(fne.traffic, uninhibitWrites);
        fne.traffic.p25TrafficHandler()->write_TSDU_Ext_Func(TSDU_SITE_B, ExtendedFunctions::UNINHIBIT, WUID_FNE, TSDU_OWN);
        FNETestHooks::clearPeerWriteCapture(fne.traffic);
        CHECK(fne.traffic.roaming()->isUninhibitPending(TSDU_OWN));
        fne.run(inhibit, TSDU_SITE_A, ++stream);
        CHECK(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_OWN));
        CHECK_FALSE(fne.traffic.roaming()->isUninhibitPending(TSDU_OWN));

        // the FNE's own command (REST) is recorded the same way
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(fne.traffic, writes);
        fne.traffic.p25TrafficHandler()->write_TSDU_Ext_Func(TSDU_SITE_B, ExtendedFunctions::INHIBIT, WUID_FNE, TSDU_OWN);
        FNETestHooks::clearPeerWriteCapture(fne.traffic);
        CHECK(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_OWN));
        CHECK_FALSE(writes.empty());
    }

    {
        // without P25 roaming nothing is recorded, and the block is relayed as before
        TsduFne fne({});
        fne.traffic.setP25RoamingConfig(P25RoamingConfig());
        CHECK(fne.run(inhibit, TSDU_SITE_A, ++stream).count(TSDU_SITE_B) == 1U);
        CHECK_FALSE(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_OWN));
        CHECK(fne.run(uninhibit, TSDU_SITE_A, ++stream).count(TSDU_SITE_B) == 1U);
        CHECK_FALSE(fne.traffic.roaming()->isUninhibitPending(TSDU_OWN));
    }
}

TEST_CASE("P25 roaming inhibit: an inhibit block from another system naming an own unit by its full identity is recorded at the home",
    "[p25][fne][roaming][traffic][inhibit]")
{
    using namespace p25::defines;

    uint32_t stream = 0x3500U;

    // a unit of $911 (named by its home identity once the link names it) or its console inhibits our unit, named by its
    //  full identity: the destination is flagged with this system's identity
    const uint8_t flags = network::NET_CTRL_DST_SUID;
    const std::vector<uint8_t> inhibit = extFunction(ExtendedFunctions::INHIBIT, TSDU_FOREIGN, TSDU_OWN, WACN, 0x13BU, flags);
    const std::vector<uint8_t> console = extFunction(ExtendedFunctions::INHIBIT, WUID_FNE, TSDU_OWN, WACN, 0x13BU, flags);
    const std::vector<uint8_t> uninhibit = extFunction(ExtendedFunctions::UNINHIBIT, TSDU_FOREIGN, TSDU_OWN, WACN, 0x13BU, flags);
    const std::vector<uint8_t> uninhibitConsole = extFunction(ExtendedFunctions::UNINHIBIT, WUID_FNE, TSDU_OWN, WACN, 0x13BU, flags);
    const std::vector<uint8_t> uninhibitAck = extFunction(ExtendedFunctions::UNINHIBIT_ACK, TSDU_FOREIGN, TSDU_OWN, WACN, 0x13BU, flags);

    {
        // the command is recorded as it is sent (TIA-102.AABD-B 13.3.1), whether a unit or a console sends it, and the
        //  uninhibit leaves the unit a normal unit with the uninhibit pending (13.4.1)
        TsduFne fne({ inhibitSystem(WACN, 0x911U) });
        CHECK_FALSE(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_OWN));
        CHECK(fne.run(inhibit, TSDU_LINK_911, ++stream).count(TSDU_SITE_B) == 1U);
        CHECK(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_OWN));

        CHECK(fne.run(uninhibit, TSDU_LINK_911, ++stream).count(TSDU_SITE_B) == 1U);
        CHECK_FALSE(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_OWN));
        CHECK(fne.traffic.roaming()->isUninhibitPending(TSDU_OWN));

        // a new inhibit replaces the pending uninhibit
        CHECK(fne.run(console, TSDU_LINK_911, ++stream).count(TSDU_SITE_B) == 1U);
        CHECK(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_OWN));
        CHECK_FALSE(fne.traffic.roaming()->isUninhibitPending(TSDU_OWN));

        // the unit's acknowledgement of the uninhibit clears the record, whoever sent the command
        CHECK(fne.run(uninhibitConsole, TSDU_LINK_911, ++stream).count(TSDU_SITE_B) == 1U);
        CHECK(fne.traffic.roaming()->isUninhibitPending(TSDU_OWN));
        fne.run(uninhibitAck, TSDU_LINK_911, ++stream);
        CHECK_FALSE(fne.traffic.roaming()->isUninhibitPending(TSDU_OWN));
        CHECK_FALSE(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_OWN));
    }

    {
        // a command the link policy refuses is neither repeated nor recorded
        TsduFne fne({});
        CHECK(fne.run(inhibit, TSDU_LINK_911, ++stream).empty());
        CHECK_FALSE(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_OWN));
    }

    {
        // a unit of the sending system as the destination belongs to its own home: nothing is recorded here
        TsduFne fne({ inhibitSystem(WACN, 0x911U) });
        const std::vector<uint8_t> foreignDst = extFunction(ExtendedFunctions::INHIBIT, WUID_FNE, TSDU_FOREIGN, WACN, 0x911U, network::NET_CTRL_DST_SUID);
        fne.run(foreignDst, TSDU_LINK_911, ++stream);
        CHECK_FALSE(fne.traffic.roaming()->isHomeUnitInhibited(TSDU_FOREIGN));
    }
}

TEST_CASE("P25 roaming inhibit: a unit its home RID ACL disables is not authorized at its calling home, never radio inhibited",
    "[p25][fne][roaming][sd][inhibit]")
{
    Chain chain;

    // X is registered at S1 when its home disables it: known and registered, so the check order reaches the
    //  authorization check (BACD 5.4.2(2)(c)); nothing is recorded inhibited
    chain.h1.authorized.erase(X.unitId);
    chain.h1.disabled.insert(X.unitId);
    chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Y));
    CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_CALLING_NOT_AUTH);
    CHECK(rawResult(chain.hostS1.rx) == WIRE_CALLING_NOT_AUTH);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
    CHECK_FALSE(chain.h1.mobility.isHomeUnitInhibited(X.unitId));

    SECTION("Deregistered_It_Is_Not_Registered") {
        // revalidation deregisters it at S1, which then refuses its requests as not registered (BACD 5.4.2(2)(b))
        chain.h1.mobility.revalidateHomeRecords(g_now);
        CHECK(chain.h1.mobility.homeRecords().empty());
        chain.clear();
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Y));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_CALLING_NR);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
    }

    SECTION("Unlisted_It_Is_Unknown") {
        // a unit the RID ACL does not list at all stays unknown
        chain.clear();
        chain.h1.disabled.erase(X.unitId);
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Y));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_CALLING_UNKNOWN);
    }
}

TEST_CASE("P25 roaming inhibit: a unit its home RID ACL disables is not authorized at its called home, never radio inhibited",
    "[p25][fne][roaming][sd][inhibit]")
{
    Chain chain;
    chain.h2.sd.setInhibitSystems({ inhibitSystem(WACN, 0x911U) });

    SECTION("Registered_It_Is_Refused_Not_Authorized") {
        // Y stays registered at S2 until revalidation; every function, uninhibit and radio check included, is refused
        //  as not authorized (BACD 5.4.3(2)(d) comes before (e))
        chain.h2.authorized.erase(Y.unitId);
        chain.h2.disabled.insert(Y.unitId);
        for (uint8_t function : { (uint8_t)SuppDataFunction::CALL_ALERT, (uint8_t)SuppDataFunction::RADIO_UNINHIBIT,
                 (uint8_t)SuppDataFunction::RADIO_CHECK }) {
            chain.clear();
            chain.hostS1.send(chain.hostS1.request(function, X, Y));
            const SuppDataMessage refused = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP);
            CHECK(refused.function == function);
            CHECK(refused.result == SuppDataResult::SDE_CALLED_NOT_AUTH);
            CHECK(rawResult(chain.hostS1.rx) == WIRE_CALLED_NOT_AUTH);
            CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
        }

        CHECK_FALSE(chain.h2.mobility.isHomeUnitInhibited(Y.unitId));
    }

    SECTION("Disabled_Before_It_Registers_It_Is_Not_Registered") {
        // Z leaves its home site and asks to register at S2: its home disallows it (BACA 5.5.1(2b)(i)(3)), so it is
        //  registered nowhere and is refused as not registered (BACD 5.4.3(2)(c))
        chain.h2.authorized.erase(Z.unitId);
        chain.h2.disabled.insert(Z.unitId);
        chain.h2.localPeers.erase(Z.unitId);
        uint8_t result = 0U;
        uint8_t flags = 0xFFU;
        REQUIRE_FALSE(chain.hostS2.registerRoamer(Z, &result, &flags));
        CHECK(result == RoamResult::MME_SU_REG_DISALLOWED);
        CHECK(flags == 0x00U);
        chain.clear();
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Z));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_CALLED_NR);
        CHECK(rawResult(chain.hostS1.rx) == WIRE_CALLED_NR);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
        CHECK_FALSE(chain.h2.mobility.isHomeUnitInhibited(Z.unitId));
    }
}

TEST_CASE("P25 roaming inhibit: a radio inhibit sent through the home leaves the unit radio inhibited until an uninhibit is acknowledged",
    "[p25][fne][roaming][sd][inhibit]")
{
    Chain chain;
    chain.h2.sd.setInhibitSystems({ inhibitSystem(WACN, 0x911U) });

    // X inhibits Y: the home records the condition as the command goes out toward Y, before any acknowledgement
    //  (TIA-102.AABD-B 13.3, 13.3.1)
    chain.hostS1.send(chain.hostS1.request(SuppDataFunction::RADIO_INHIBIT, X, Y));
    const SuppDataMessage inhibit = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);
    CHECK(inhibit.function == SuppDataFunction::RADIO_INHIBIT);
    CHECK(chain.h2.mobility.isHomeUnitInhibited(Y.unitId));

    SECTION("Not_Acknowledged") {
        // the condition stands without the acknowledgement, and the next registration says so
        chain.hostS2.answer(inhibit, SuppDataResult::SDE_UNSUCCESSFUL_FWD);
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result != SuppDataResult::SUCCESS);
        CHECK(chain.h2.mobility.isHomeUnitInhibited(Y.unitId));
        uint8_t flags = 0U;
        REQUIRE(chain.hostS2.registerRoamer(Y, nullptr, &flags));
        CHECK(flags == ROAM_FLAG_RADIO_INHIBITED);
    }

    SECTION("Acknowledged") {
        chain.hostS2.answer(inhibit, SuppDataResult::SUCCESS);
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
        CHECK(chain.h2.mobility.isHomeUnitInhibited(Y.unitId));

        // other functions are refused as inhibited, nothing reaching Y's site (BACD 5.4.3(2)(e))
        for (uint8_t function : { (uint8_t)SuppDataFunction::CALL_ALERT, (uint8_t)SuppDataFunction::STATUS_QUERY,
                 (uint8_t)SuppDataFunction::RADIO_INHIBIT }) {
            chain.clear();
            chain.hostS1.send(chain.hostS1.request(function, X, Y));
            const SuppDataMessage refused = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP);
            CHECK(refused.function == function);
            CHECK(refused.result == SuppDataResult::SDE_CALLED_INHIBITED);
            CHECK(rawResult(chain.hostS1.rx) == WIRE_CALLED_INHIBITED);
            CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
        }

        // radio check and radio detach still reach it
        for (uint8_t function : { (uint8_t)SuppDataFunction::RADIO_CHECK, (uint8_t)SuppDataFunction::RADIO_DETACH }) {
            chain.clear();
            chain.hostS1.send(chain.hostS1.request(function, X, Y));
            const SuppDataMessage delivered = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);
            CHECK(delivered.function == function);
            chain.hostS2.answer(delivered, SuppDataResult::SUCCESS);
            CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
        }

        // Y moves to S1, another serving system: its registration there carries the radio inhibit flag
        //  (H2 and S1 each list the other's system behind their link to H1, so that each accepts the other there)
        P25RoamingPeerSystem pin;
        pin.peerId = 5002U;
        pin.netId = WACN;
        pin.sysId = 0x911U;
        pin.upstream = true;
        pin.behind = { RfssIdentity{ WACN, 0x13BU, 0x00U } };
        chain.h2.mobility.setPinnedSystems({ pin });
        pin.peerId = 5001U;
        pin.behind = { RfssIdentity{ WACN, 0x222U, 0x00U } };
        chain.s1.mobility.setPinnedSystems({ pin });
        uint8_t flags = 0U;
        REQUIRE(chain.hostS1.registerRoamer(Y, nullptr, &flags));
        CHECK(flags == ROAM_FLAG_RADIO_INHIBITED);

        // its own requests are refused at its calling home as inhibited (BACD 5.4.2(2)(d))
        chain.clear();
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, Y, X));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_CALLING_INHIBITED);
        CHECK(rawResult(chain.hostS1.rx) == WIRE_CALLING_INHIBITED);

        // an uninhibit reaches it at S1; one that is not acknowledged leaves it a normal unit with the uninhibit
        //  pending (TIA-102.AABD-B 13.4, 13.4.1)
        chain.clear();
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::RADIO_UNINHIBIT, X, Y));
        const SuppDataMessage unacked = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_REQ);
        CHECK(unacked.destUnit == Y);
        chain.hostS1.answer(unacked, SuppDataResult::SDE_UNSUCCESSFUL_FWD);
        CHECK_FALSE(chain.h2.mobility.isHomeUnitInhibited(Y.unitId));
        CHECK(chain.h2.mobility.isUninhibitPending(Y.unitId));

        // an acknowledged one clears it: requests reach Y again and its next registration carries no flag
        chain.clear();
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::RADIO_UNINHIBIT, X, Y));
        const SuppDataMessage acked = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_REQ);
        chain.hostS1.answer(acked, SuppDataResult::SUCCESS);
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
        CHECK_FALSE(chain.h2.mobility.isHomeUnitInhibited(Y.unitId));

        chain.clear();
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Y));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_REQ).destUnit == Y);

        flags = 0xFFU;
        REQUIRE(chain.hostS1.registerRoamer(Y, nullptr, &flags));
        CHECK(flags == 0x00U);
    }
}

TEST_CASE("P25 roaming inhibit: a radio inhibit the home refuses records nothing", "[p25][fne][roaming][sd][inhibit]")
{
    // X's home is not listed at Y's home: the inhibit never goes out, so Y is not inhibited
    Chain chain;
    chain.hostS1.send(chain.hostS1.request(SuppDataFunction::RADIO_INHIBIT, X, Y));
    CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_CALLED_NOT_AUTH);
    CHECK_FALSE(chain.h2.mobility.isHomeUnitInhibited(Y.unitId));
}

namespace {
    /** @brief General FNE address of system $222, the source of an uninhibit its home starts again (BACD 2.1.1). */
    const SUID H2_FNE = { WACN, 0x222U, p25::defines::WUID_FNE };

    /**
     * @brief Leaves an uninhibit of Y pending at H2: Y is inhibited, then X's uninhibit reaches S2 and is not
     *  acknowledged there.
     * @param chain Chain.
     */
    void leaveUninhibitPending(Chain& chain)
    {
        chain.h2.sd.setInhibitSystems({ inhibitSystem(WACN, 0x911U) });
        chain.h2.mobility.recordRadioInhibit(Y.unitId);
        chain.clear();
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::RADIO_UNINHIBIT, X, Y));
        const SuppDataMessage unacked = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);
        chain.hostS2.answer(unacked, SuppDataResult::SDE_UNSUCCESSFUL_FWD);
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result != SuppDataResult::SUCCESS);
        chain.clear();
    }

    /**
     * @brief Gets the raw supplementary data requests a host received.
     * @param host Host.
     * @returns std::vector<std::vector<uint8_t>> Encoded requests, in arrival order.
     */
    std::vector<std::vector<uint8_t>> rawRequests(const FakeHost& host)
    {
        std::vector<std::vector<uint8_t>> out;
        for (const Received& r : host.rx) {
            if (r.subFunc == NET_SUBFUNC::ROAM_SD_REQ) {
                out.push_back(r.data);
            }
        }
        return out;
    }
} // namespace

TEST_CASE("P25 roaming inhibit: an uninhibit the unit does not acknowledge stays pending and its home starts it again at its next registration",
    "[p25][fne][roaming][sd][inhibit]")
{
    Chain chain;
    leaveUninhibitPending(chain);

    // pending: a normal unit, its uninhibit kept for its next presence (TIA-102.AABD-B 13.4, 13.4.1)
    CHECK_FALSE(chain.h2.mobility.isHomeUnitInhibited(Y.unitId));
    CHECK(chain.h2.mobility.isUninhibitPending(Y.unitId));

    // nothing is started without a registration
    for (uint32_t i = 0U; i < 20U; i++) {
        g_now += 500U;
        chain.h2.sd.clock(g_now);
    }
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());

    SECTION("Registration_At_The_Same_Serving_System") {
        // Y registers again at S2: no radio inhibit flag, so S2 inhibits nothing; the home answers first, then starts
        //  the uninhibit toward S2 from the system's General FNE address
        uint8_t flags = 0xFFU;
        REQUIRE(chain.hostS2.registerRoamer(Y, nullptr, &flags));
        CHECK(flags == 0x00U);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
        chain.h2.sd.clock(g_now);
        const SuppDataMessage req = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);
        CHECK(req.function == SuppDataFunction::RADIO_UNINHIBIT);
        CHECK(req.source == H2_FNE);
        CHECK(req.destUnit == Y);
        CHECK_FALSE(req.groupDest);
        CHECK(req.tagRfss.netId == WACN);
        CHECK(req.tagRfss.sysId == 0x222U);
        CHECK(req.tagSeq != 0U);

        // the acknowledgement clears the record, with nothing sent anywhere else
        chain.hostS2.answer(req, SuppDataResult::SUCCESS);
        CHECK_FALSE(chain.h2.mobility.isUninhibitPending(Y.unitId));
        CHECK_FALSE(chain.h2.mobility.isHomeUnitInhibited(Y.unitId));
        CHECK(chain.hostS1.rx.empty());
        CHECK(chain.hostH2.rx.empty());

        // a later registration starts nothing
        chain.clear();
        REQUIRE(chain.hostS2.registerRoamer(Y, nullptr, &flags));
        chain.h2.sd.clock(g_now);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
    }

    SECTION("Not_Acknowledged_Again_It_Waits_For_The_Next_Registration") {
        REQUIRE(chain.hostS2.registerRoamer(Y));
        chain.h2.sd.clock(g_now);
        chain.hostS2.answer(chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ), SuppDataResult::SDE_UNSUCCESSFUL_FWD);
        CHECK(chain.h2.mobility.isUninhibitPending(Y.unitId));

        // no loop: nothing more until the unit next makes its presence known
        chain.clear();
        for (uint32_t i = 0U; i < 40U; i++) {
            g_now += 500U;
            chain.h2.sd.clock(g_now);
        }
        CHECK(chain.hostS2.rx.empty());

        // a registration timer refresh is not the unit's presence
        uint8_t flags = 0xFFU;
        REQUIRE(chain.hostS2.registerRoamer(Y, nullptr, &flags, RoamPresence::NOT_CONFIRMED));
        CHECK(flags == 0x00U);
        chain.h2.sd.clock(g_now);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());

        // its next registration is
        REQUIRE(chain.hostS2.registerRoamer(Y));
        chain.h2.sd.clock(g_now);
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ).function == SuppDataFunction::RADIO_UNINHIBIT);
    }

    SECTION("Registrations_While_One_Is_Open_Start_One") {
        REQUIRE(chain.hostS2.registerRoamer(Y));
        REQUIRE(chain.hostS2.registerRoamer(Y));
        chain.h2.sd.clock(g_now);
        REQUIRE(chain.hostS2.registerRoamer(Y));
        chain.h2.sd.clock(g_now);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
        CHECK(FNETestHooks::sdTransactionCount(chain.h2.sd) == 1U);
    }

    SECTION("Retransmitted_Unchanged_Until_Answered") {
        REQUIRE(chain.hostS2.registerRoamer(Y));
        chain.h2.sd.clock(g_now);
        REQUIRE(rawRequests(chain.hostS2).size() == 1U);

        // the home's own request is sent again on its retransmission schedule, byte for byte; S2 relays the copy, so
        //  that the site answers its delivery once
        g_now += ROAM_RETRANSMIT_T1_MS - 1U;
        chain.h2.sd.clock(g_now);
        CHECK(rawRequests(chain.hostS2).size() == 1U);
        g_now += 1U;
        chain.h2.sd.clock(g_now);
        const std::vector<std::vector<uint8_t>> copies = rawRequests(chain.hostS2);
        REQUIRE(copies.size() == 2U);
        CHECK(copies[0U] == copies[1U]);

        const SuppDataMessage req = chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ)[0U];
        chain.hostS2.answer(req, SuppDataResult::SUCCESS);
        chain.hostS2.answer(req, SuppDataResult::SUCCESS);
        CHECK_FALSE(chain.h2.mobility.isUninhibitPending(Y.unitId));

        chain.clear();
        for (uint32_t i = 0U; i < 10U; i++) {
            g_now += 500U;
            chain.h2.sd.clock(g_now);
        }
        CHECK(chain.hostS2.rx.empty());
    }

    SECTION("Unanswered_It_Times_Out_And_Stays_Pending") {
        REQUIRE(chain.hostS2.registerRoamer(Y));
        chain.h2.sd.clock(g_now);
        g_now += ROAM_SD_CALLED_HOME_TIMEOUT_MS;
        chain.h2.sd.clock(g_now);
        CHECK(chain.h2.mobility.isUninhibitPending(Y.unitId));

        chain.clear();
        for (uint32_t i = 0U; i < 20U; i++) {
            g_now += 500U;
            chain.h2.sd.clock(g_now);
        }
        CHECK(chain.hostS2.rx.empty());
    }

    SECTION("A_New_Inhibit_Replaces_It") {
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::RADIO_INHIBIT, X, Y));
        chain.hostS2.answer(chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ), SuppDataResult::SUCCESS);
        CHECK(chain.h2.mobility.isHomeUnitInhibited(Y.unitId));
        CHECK_FALSE(chain.h2.mobility.isUninhibitPending(Y.unitId));

        chain.clear();
        uint8_t flags = 0U;
        REQUIRE(chain.hostS2.registerRoamer(Y, nullptr, &flags));
        CHECK(flags == ROAM_FLAG_RADIO_INHIBITED);
        chain.h2.sd.clock(g_now);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
    }

    SECTION("A_New_Inhibit_Between_Registration_And_Start_Cancels_The_Start") {
        REQUIRE(chain.hostS2.registerRoamer(Y));
        chain.h2.mobility.recordRadioInhibit(Y.unitId);
        chain.h2.sd.clock(g_now);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
    }
}

TEST_CASE("P25 roaming inhibit: a pending uninhibit is started again toward another serving system the unit registers at",
    "[p25][fne][roaming][sd][inhibit]")
{
    Chain chain;
    leaveUninhibitPending(chain);

    // Y moves to S1 (H2 and S1 each list the other's system behind their link to H1)
    P25RoamingPeerSystem pin;
    pin.peerId = 5002U;
    pin.netId = WACN;
    pin.sysId = 0x911U;
    pin.upstream = true;
    pin.behind = { RfssIdentity{ WACN, 0x13BU, 0x00U } };
    chain.h2.mobility.setPinnedSystems({ pin });
    pin.peerId = 5001U;
    pin.behind = { RfssIdentity{ WACN, 0x222U, 0x00U } };
    chain.s1.mobility.setPinnedSystems({ pin });

    uint8_t flags = 0xFFU;
    REQUIRE(chain.hostS1.registerRoamer(Y, nullptr, &flags));
    CHECK(flags == 0x00U);
    chain.clear();
    chain.h2.sd.clock(g_now);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
    const SuppDataMessage req = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_REQ);
    CHECK(req.function == SuppDataFunction::RADIO_UNINHIBIT);
    CHECK(req.source == H2_FNE);
    CHECK(req.destUnit == Y);

    chain.hostS1.answer(req, SuppDataResult::SUCCESS);
    CHECK_FALSE(chain.h2.mobility.isUninhibitPending(Y.unitId));
    CHECK_FALSE(chain.h2.mobility.isHomeUnitInhibited(Y.unitId));
}

TEST_CASE("P25 roaming inhibit: a serving FNE refuses an uninhibit from the General FNE address arriving off the unit's home link",
    "[p25][fne][roaming][sd][inhibit]")
{
    Chain chain;

    // a link of system $911 asks S2 to deliver it to Y: refused, as Y's registration came back on another link
    Probe other(chain.s2, 7001U, WACN, 0x911U);
    injectOn(chain.s2, other.link, 0x950U, SuppDataFunction::RADIO_UNINHIBIT, SuppDataRole::CALLED_SERVING, H2_FNE, Y);
    const std::vector<SuppDataMessage> refused = decodeAll(other.rx, NET_SUBFUNC::ROAM_SD_RSP);
    REQUIRE(refused.size() == 1U);
    CHECK(refused[0U].result == SuppDataResult::SDE_SU_NR_AT_SERVING);
    CHECK(rawResult(other.rx) == WIRE_SU_NR_AT_SERVING);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());

    // a second link presenting Y's home system is not Y's home link either: nothing reaches Y's site
    Probe second(chain.s2, 7002U, WACN, 0x222U);
    injectOn(chain.s2, second.link, 0x951U, SuppDataFunction::RADIO_UNINHIBIT, SuppDataRole::CALLED_SERVING, H2_FNE, Y);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());

    // positive control, differing only in the arrival link: from Y's home link it is delivered
    injectOn(chain.s2, P25RoamingLink{ 5003U, true }, 0x952U, SuppDataFunction::RADIO_UNINHIBIT, SuppDataRole::CALLED_SERVING, H2_FNE, Y);
    CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ).source == H2_FNE);
}

TEST_CASE("P25 roaming inhibit: nothing is recorded pending or started again without a system identity",
    "[p25][fne][roaming][sd][inhibit]")
{
    SdFne fne(WACN, 0x222U);
    fne.mobility.setIdentity(0U, 0U, ROAM_DEFAULT_EXPIRES);
    fne.mobility.recordRadioUninhibitPending(Y.unitId);
    CHECK_FALSE(fne.mobility.isUninhibitPending(Y.unitId));
    CHECK(fne.mobility.takeUninhibitRestarts().empty());

    // out of range Unit IDs are not recorded either
    SdFne own(WACN, 0x222U);
    own.mobility.recordRadioUninhibitPending(0U);
    own.mobility.recordRadioUninhibitPending(ROAM_MAX_UNIT_ID + 1U);
    CHECK_FALSE(own.mobility.isUninhibitPending(0U));
    CHECK_FALSE(own.mobility.isUninhibitPending(ROAM_MAX_UNIT_ID + 1U));
    own.mobility.recordRadioUninhibitPending(ROAM_MAX_UNIT_ID);
    CHECK(own.mobility.isUninhibitPending(ROAM_MAX_UNIT_ID));
}

// ---------------------------------------------------------------------------
//  Operator inhibit and uninhibit of a roamer from a site host
// ---------------------------------------------------------------------------

namespace {
    /** @brief General FNE address of X's serving system $13B, the source of an operator's request at its sites. */
    const SUID S1_FNE = { WACN, 0x13BU, p25::defines::WUID_FNE };
    /** @brief General FNE address of X's home system $911. */
    const SUID H1_FNE = { WACN, 0x911U, p25::defines::WUID_FNE };

    /**
     * @brief Lets site host 1001 at S1 originate an operator's request and lets X's home accept S1's system.
     * @param chain Chain.
     */
    void allowOperator(Chain& chain)
    {
        chain.s1.sd.setOperatorPeers({ chain.hostS1.link.peerId });
        chain.h1.sd.setInhibitSystems({ inhibitSystem(WACN, 0x13BU) });
        chain.clear();
    }

    /**
     * @brief Checks that an operator's request was refused at S1 with SDE_CALLING_NOT_AUTH and nothing left S1.
     * @param chain Chain.
     * @param function Function of the request.
     */
    void checkRefusedAtS1(Chain& chain, uint8_t function)
    {
        const SuppDataMessage refused = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(refused.function == function);
        CHECK(refused.result == SuppDataResult::SDE_CALLING_NOT_AUTH);
        CHECK(rawResult(chain.hostS1.rx) == WIRE_CALLING_NOT_AUTH);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
        CHECK(FNETestHooks::sdTransactionCount(chain.s1.sd) == 0U);
        CHECK(FNETestHooks::sdTransactionCount(chain.h1.sd) == 0U);
        CHECK_FALSE(chain.h1.mobility.isHomeUnitInhibited(X.unitId));
        CHECK_FALSE(chain.h1.mobility.isUninhibitPending(X.unitId));
    }
} // namespace

TEST_CASE("P25 roaming inhibit: an operator's inhibit and uninhibit of a roamer from a listed site host go through the roamer's home",
    "[p25][fne][roaming][sd][inhibit][operator]")
{
    for (uint8_t function : INHIBIT_FUNCTIONS) {
        Chain chain;
        allowOperator(chain);
        if (function == SuppDataFunction::RADIO_UNINHIBIT) {
            chain.h1.mobility.recordRadioInhibit(X.unitId);
        }

        // the operator at S1's site names S1's General FNE address as the source and X as the destination; S1 takes
        //  the calling serving and calling home roles, X's home H1 the destination home role, and the request comes
        //  back to X's site as its delivery
        chain.hostS1.send(chain.hostS1.request(function, S1_FNE, X));
        const SuppDataMessage delivered = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_REQ);
        CHECK(delivered.function == function);
        CHECK(delivered.targetRole == SuppDataRole::CALLED_SERVING);
        CHECK(delivered.source == S1_FNE);
        CHECK(delivered.destUnit == X);
        CHECK_FALSE(delivered.groupDest);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_RSP).empty());
        if (function == SuppDataFunction::RADIO_INHIBIT) {
            CHECK(chain.h1.mobility.isHomeUnitInhibited(X.unitId));
        }
        else {
            CHECK_FALSE(chain.h1.mobility.isHomeUnitInhibited(X.unitId));
            CHECK(chain.h1.mobility.isUninhibitPending(X.unitId));
        }

        // the site's acknowledgement returns to the operator's request
        chain.hostS1.rx.clear();
        chain.hostS1.answer(delivered, SuppDataResult::SUCCESS);
        const SuppDataMessage answer = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(answer.result == SuppDataResult::SUCCESS);
        CHECK(answer.function == function);
        CHECK(answer.source == S1_FNE);
        CHECK(chain.h1.warnings == 0U);
        CHECK(chain.s1.warnings == 0U);

        // the home's record is what X's next registration carries
        uint8_t flags = 0xFFU;
        REQUIRE(chain.hostS1.registerRoamer(X, nullptr, &flags));
        CHECK(flags == ((function == SuppDataFunction::RADIO_INHIBIT) ? ROAM_FLAG_RADIO_INHIBITED : 0x00U));
        CHECK_FALSE(chain.h1.mobility.isUninhibitPending(X.unitId));
    }
}

TEST_CASE("P25 roaming inhibit: an operator's retransmitted request reaches the roamer's site as copies of one delivery",
    "[p25][fne][roaming][sd][inhibit][operator]")
{
    Chain chain;
    allowOperator(chain);

    // as for any request, a copy is relayed on the same hops with the same hop transaction, so the site takes it as a
    //  retransmission of one delivery (the host side test holds the one air transaction)
    const SuppDataMessage req = chain.hostS1.request(SuppDataFunction::RADIO_INHIBIT, S1_FNE, X);
    chain.hostS1.send(req);
    chain.hostS1.send(req);
    const std::vector<std::vector<uint8_t>> copies = rawRequests(chain.hostS1);
    REQUIRE(copies.size() == 2U);
    CHECK(copies[1U] == copies[0U]);
    CHECK(FNETestHooks::sdTransactionCount(chain.h1.sd) == 1U);

    const SuppDataMessage delivered = chain.hostS1.received(NET_SUBFUNC::ROAM_SD_REQ)[0U];
    chain.hostS1.rx.clear();
    chain.hostS1.answer(delivered, SuppDataResult::SUCCESS);
    CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
    CHECK(chain.h1.mobility.isHomeUnitInhibited(X.unitId));
}

TEST_CASE("P25 roaming inhibit: an operator's uninhibit the roamer does not acknowledge stays pending at its home and is started again",
    "[p25][fne][roaming][sd][inhibit][operator]")
{
    Chain chain;
    allowOperator(chain);
    chain.h1.mobility.recordRadioInhibit(X.unitId);

    chain.hostS1.send(chain.hostS1.request(SuppDataFunction::RADIO_UNINHIBIT, S1_FNE, X));
    const SuppDataMessage delivered = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_REQ);
    chain.hostS1.rx.clear();
    chain.hostS1.answer(delivered, SuppDataResult::SDE_UNSUCCESSFUL_FWD);
    CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_UNSUCCESSFUL_FWD);
    CHECK(chain.h1.mobility.isUninhibitPending(X.unitId));
    CHECK_FALSE(chain.h1.mobility.isHomeUnitInhibited(X.unitId));

    // X's next Confirmed registration: a normal unit, and its home starts the uninhibit again from its own General FNE
    //  address (TIA-102.AABD-B 13.4.1)
    chain.clear();
    uint8_t flags = 0xFFU;
    REQUIRE(chain.hostS1.registerRoamer(X, nullptr, &flags));
    CHECK(flags == 0x00U);
    chain.h1.sd.clock(g_now);
    const SuppDataMessage again = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_REQ);
    CHECK(again.function == SuppDataFunction::RADIO_UNINHIBIT);
    CHECK(again.source == H1_FNE);
    CHECK(again.destUnit == X);
    chain.hostS1.answer(again, SuppDataResult::SUCCESS);
    CHECK_FALSE(chain.h1.mobility.isUninhibitPending(X.unitId));
}

TEST_CASE("P25 roaming inhibit: an operator's request is refused at its own FNE unless its host is listed",
    "[p25][fne][roaming][sd][inhibit][operator]")
{
    for (uint8_t function : INHIBIT_FUNCTIONS) {
        SECTION("Key_Absent_" + std::to_string(function)) {
            Chain chain;
            chain.h1.sd.setInhibitSystems({ inhibitSystem(WACN, 0x13BU) });
            chain.clear();
            chain.hostS1.send(chain.hostS1.request(function, S1_FNE, X));
            checkRefusedAtS1(chain, function);
            CHECK(chain.s1.warnings == 1U);
        }

        SECTION("Another_Peer_Listed_" + std::to_string(function)) {
            Chain chain;
            allowOperator(chain);
            chain.s1.sd.setOperatorPeers({ 1002U });
            chain.hostS1.send(chain.hostS1.request(function, S1_FNE, X));
            checkRefusedAtS1(chain, function);

            // positive control, differing only in the list
            chain.clear();
            chain.s1.sd.setOperatorPeers({ 1002U, chain.hostS1.link.peerId });
            chain.hostS1.send(chain.hostS1.request(function, S1_FNE, X));
            CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_REQ).function == function);
        }

        SECTION("Emptied_List_" + std::to_string(function)) {
            Chain chain;
            allowOperator(chain);
            chain.s1.sd.setOperatorPeers({});
            chain.hostS1.send(chain.hostS1.request(function, S1_FNE, X));
            checkRefusedAtS1(chain, function);
        }
    }
}

TEST_CASE("P25 roaming inhibit: an operator's request is refused at the roamer's home unless it lists the operator's system",
    "[p25][fne][roaming][sd][inhibit][operator]")
{
    for (uint8_t function : INHIBIT_FUNCTIONS) {
        Chain chain;
        allowOperator(chain);
        chain.h1.sd.setInhibitSystems({ inhibitSystem(WACN, 0x222U) });
        chain.clear();

        chain.hostS1.send(chain.hostS1.request(function, S1_FNE, X));
        const SuppDataMessage refused = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(refused.result == SuppDataResult::SDE_CALLED_NOT_AUTH);
        CHECK(rawResult(chain.hostS1.rx) == WIRE_CALLED_NOT_AUTH);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
        CHECK_FALSE(chain.h1.mobility.isHomeUnitInhibited(X.unitId));
        CHECK_FALSE(chain.h1.mobility.isUninhibitPending(X.unitId));
        CHECK(chain.h1.warnings == 1U);
    }
}

TEST_CASE("P25 roaming inhibit: the General FNE address as a source is refused for any other function, even from a listed host",
    "[p25][fne][roaming][sd][inhibit][operator]")
{
    const uint8_t functions[] = { SuppDataFunction::CALL_ALERT, SuppDataFunction::RADIO_CHECK, SuppDataFunction::RADIO_DETACH,
        SuppDataFunction::STATUS_QUERY };
    for (uint8_t function : functions) {
        Chain chain;
        allowOperator(chain);
        chain.hostS1.send(chain.hostS1.request(function, S1_FNE, X));
        checkRefusedAtS1(chain, function);
    }
}

TEST_CASE("P25 roaming inhibit: another system's General FNE address from a site host is not an operator",
    "[p25][fne][roaming][sd][inhibit][operator]")
{
    for (uint8_t function : INHIBIT_FUNCTIONS) {
        Chain chain;
        allowOperator(chain);

        // a host claims X's home's General FNE address: no roamer of that identity is served here, refused as before
        chain.hostS1.send(chain.hostS1.request(function, H1_FNE, X));
        const SuppDataMessage refused = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(refused.result == SuppDataResult::SDE_CALLING_NR);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
        CHECK(FNETestHooks::sdTransactionCount(chain.h1.sd) == 0U);
        CHECK_FALSE(chain.h1.mobility.isHomeUnitInhibited(X.unitId));
    }
}

TEST_CASE("P25 roaming inhibit: this system's General FNE address as a source is refused from any FNE link",
    "[p25][fne][roaming][sd][inhibit][operator]")
{
    for (uint8_t function : INHIBIT_FUNCTIONS) {
        Chain chain;
        allowOperator(chain);

        // another system asks S1 to be the calling home of S1's own General FNE address
        Probe probe(chain.s1, 7010U, WACN, 0x444U);
        probe.inject(function, SuppDataRole::CALLING_HOME, S1_FNE, X);
        //  (the link binding refuses it first, as the tag names S1's own RFSS; the operator rule refuses it as well)
        std::vector<SuppDataMessage> refused = decodeAll(probe.rx, NET_SUBFUNC::ROAM_SD_RSP);
        REQUIRE(refused.size() == 1U);
        CHECK(refused[0U].result != SuppDataResult::SUCCESS);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_REQ).empty());

        // and the same from S1's link toward its master H1, even with the link's peer ID listed
        chain.s1.sd.setOperatorPeers({ chain.hostS1.link.peerId, 5001U });
        injectOn(chain.s1, P25RoamingLink{ 5001U, true }, 0xC01U, function, SuppDataRole::CALLING_HOME, S1_FNE, X);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
        CHECK(FNETestHooks::sdTransactionCount(chain.h1.sd) == 0U);
        CHECK_FALSE(chain.h1.mobility.isHomeUnitInhibited(X.unitId));
        CHECK_FALSE(chain.h1.mobility.isUninhibitPending(X.unitId));
    }
}
