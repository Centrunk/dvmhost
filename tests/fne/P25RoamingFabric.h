// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @file P25RoamingFabric.h
 * @ingroup fne_network
 *
 * Socket-free fabric joining production P25RoamingService, P25RoamingSuppDataService and RoamingClient instances.
 * Every datagram is recorded per direction with its exact bytes, and may be dropped or delivered twice by rule, so that
 * loss, retransmission and duplicate handling can be tested deterministically on a simulated clock.
 */
#if !defined(__P25_ROAMING_FABRIC_H__)
#define __P25_ROAMING_FABRIC_H__

#include "fne/network/P25RoamingService.h"
#include "fne/network/P25RoamingSuppDataService.h"
#include "host/p25/RoamingClient.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingSuppData.h"

#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace roamfabric
{
    // ---------------------------------------------------------------------------
    //  Class Prototypes
    // ---------------------------------------------------------------------------

    class Fabric;

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One datagram carried by the fabric.
     * @ingroup fne_network
     */
    struct Datagram {
        std::string dir;                                //!< Direction name ("A>B").
        uint8_t subFunc = 0U;                           //!< ROAMING sub-function.
        std::vector<uint8_t> bytes;                     //!< Encoded message.
        bool dropped = false;                           //!< Flag indicating the fabric dropped it.
    };

    /** @brief Delivery function for one link direction. */
    typedef std::function<void(uint8_t, const uint8_t*, uint32_t)> Delivery;

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Records, drops and duplicates datagrams by direction and sub-function, and owns the simulated clock.
     * @ingroup fne_network
     */
    class Fabric {
    public:
        /**
         * @brief Initializes a new instance of the Fabric class.
         */
        Fabric() : now(0U), trace(), m_rules(), m_clocks() { /* stub */ }

        /**
         * @brief Drops the next datagrams of a direction and sub-function.
         * @param dir Direction name.
         * @param subFunc ROAMING sub-function.
         * @param count Number to drop (0xFFFFFFFF drops every one until cleared).
         */
        void drop(const std::string& dir, uint8_t subFunc, uint32_t count = 1U) { m_rules[Key(dir, subFunc)].drop = count; }
        /**
         * @brief Delivers the next datagrams of a direction and sub-function twice.
         * @param dir Direction name.
         * @param subFunc ROAMING sub-function.
         * @param count Number to duplicate.
         */
        void duplicate(const std::string& dir, uint8_t subFunc, uint32_t count = 1U) { m_rules[Key(dir, subFunc)].dup = count; }
        /**
         * @brief Clears every drop and duplicate rule.
         */
        void clearRules() { m_rules.clear(); }
        /**
         * @brief Wraps a receive function into a recording delivery for one direction.
         * @param dir Direction name.
         * @param to Receive function of the far end.
         * @returns Delivery Recording delivery.
         */
        Delivery wire(const std::string& dir, Delivery to)
        {
            return [this, dir, to](uint8_t subFunc, const uint8_t* data, uint32_t length) {
                Datagram d;
                d.dir = dir;
                d.subFunc = subFunc;
                d.bytes.assign(data, data + length);

                bool twice = false;
                auto rule = m_rules.find(Key(dir, subFunc));
                if (rule != m_rules.end() && rule->second.drop > 0U) {
                    d.dropped = true;
                    if (rule->second.drop != 0xFFFFFFFFU) {
                        rule->second.drop--;
                    }
                }
                else if (rule != m_rules.end() && rule->second.dup > 0U) {
                    twice = true;
                    rule->second.dup--;
                }

                trace.push_back(d);
                if (!d.dropped) {
                    to(subFunc, d.bytes.data(), (uint32_t)d.bytes.size());
                    if (twice) {
                        to(subFunc, d.bytes.data(), (uint32_t)d.bytes.size());
                    }
                }
            };
        }
        /**
         * @brief Gets the datagrams of a direction and sub-function, dropped ones included.
         * @param dir Direction name.
         * @param subFunc ROAMING sub-function.
         * @returns std::vector<Datagram> Datagrams in send order.
         */
        std::vector<Datagram> sent(const std::string& dir, uint8_t subFunc) const
        {
            std::vector<Datagram> out;
            for (const Datagram& d : trace) {
                if (d.dir == dir && d.subFunc == subFunc) {
                    out.push_back(d);
                }
            }
            return out;
        }
        /**
         * @brief Counts the datagrams of a direction and sub-function, dropped ones included.
         * @param dir Direction name.
         * @param subFunc ROAMING sub-function.
         * @returns size_t Count.
         */
        size_t count(const std::string& dir, uint8_t subFunc) const { return sent(dir, subFunc).size(); }
        /**
         * @brief Counts the distinct transactions of a direction and sub-function.
         * @param dir Direction name.
         * @param subFunc ROAMING sub-function.
         * @returns size_t Count of distinct transaction IDs.
         */
        size_t transactions(const std::string& dir, uint8_t subFunc) const
        {
            std::set<uint32_t> ids;
            for (const Datagram& d : sent(dir, subFunc)) {
                if (d.bytes.size() >= 6U) {
                    ids.insert(((uint32_t)d.bytes[2U] << 24) | ((uint32_t)d.bytes[3U] << 16) | ((uint32_t)d.bytes[4U] << 8) | d.bytes[5U]);
                }
            }
            return ids.size();
        }
        /**
         * @brief Adds a clock function run on every 100 ms step.
         * @param clock Clock function taking the absolute time and the step in milliseconds.
         */
        void addClock(std::function<void(uint64_t, uint32_t)> clock) { m_clocks.push_back(clock); }
        /**
         * @brief Advances the simulated clock in 100 ms steps.
         * @param ms Milliseconds to advance.
         */
        void advance(uint32_t ms)
        {
            for (uint32_t done = 0U; done < ms; done += 100U) {
                now += 100U;
                for (auto& clock : m_clocks) {
                    clock(now, 100U);
                }
            }
        }

        uint64_t now;                                   //!< Simulated time in milliseconds.
        std::vector<Datagram> trace;                    //!< Every datagram in send order.

    private:
        /** @brief Rule key: (direction, sub-function). */
        typedef std::pair<std::string, uint8_t> Key;

        /**
         * @brief Drop and duplicate counts of one rule.
         * @ingroup fne_network
         */
        struct Rule {
            uint32_t drop = 0U;                         //!< Datagrams left to drop.
            uint32_t dup = 0U;                          //!< Datagrams left to deliver twice.
        };

        std::map<Key, Rule> m_rules;
        std::vector<std::function<void(uint64_t, uint32_t)>> m_clocks;
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One FNE: production mobility and supplementary data services with a recording host adapter.
     * @ingroup fne_network
     */
    class FabricFne : public network::P25RoamingServiceHost, public network::P25RoamingSuppDataHost {
    public:
        /**
         * @brief Initializes a new instance of the FabricFne class.
         * @param fabric Fabric (clock source).
         * @param netId System WACN ID.
         * @param sysId System ID.
         */
        FabricFne(Fabric& fabric, uint32_t netId, uint32_t sysId) :
            mobility(this),
            sd(&mobility, this, this),
            authorized(),
            disabled(),
            localPeers(),
            groups(),
            links(),
            routes(),
            routeSets(0U),
            m_fabric(fabric)
        {
            mobility.setIdentity(netId, sysId, network::roaming::ROAM_DEFAULT_EXPIRES);
        }
        FabricFne(const FabricFne&) = delete;
        FabricFne& operator=(const FabricFne&) = delete;

        /**
         * @brief Hands a received datagram to the service owning its sub-function.
         * @param link Arrival link.
         * @param subFunc ROAMING sub-function.
         * @param data Encoded message.
         * @param length Message length.
         */
        void receive(const network::P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length)
        {
            if (network::roaming::P25RoamingSuppData::isSuppDataMessage(subFunc, data, length)) {
                sd.process(link, subFunc, data, length, m_fabric.now);
            }
            else {
                mobility.process(link, subFunc, data, length, m_fabric.now);
            }
        }
        /**
         * @brief Delivers a send through the wired link.
         * @param link Link.
         * @param subFunc ROAMING sub-function.
         * @param data Encoded message.
         * @param length Message length.
         * @returns bool True if the link is wired.
         */
        bool sendRoaming(const network::P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length) override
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
         * @brief Records a SUID route.
         * @param suid SUID.
         * @param link Next-hop link.
         */
        void setUnitRoute(const network::roaming::SUID& suid, const network::P25RoamingLink& link) override
        {
            routes[suid.pack()] = link;
            routeSets++;
        }
        /**
         * @brief Removes a SUID route owned by the link.
         * @param suid SUID.
         * @param link Next-hop link.
         */
        void eraseUnitRoute(const network::roaming::SUID& suid, const network::P25RoamingLink& link) override
        {
            auto it = routes.find(suid.pack());
            if (it != routes.end() && it->second == link) {
                routes.erase(it);
            }
        }
        /**
         * @brief Answers from the group table.
         * @param groupId Group ID.
         * @param[out] profile Group service profile.
         * @returns bool True if the table holds the group.
         */
        bool findHomeGroup(uint32_t groupId, network::roaming::GroupServiceProfile& profile) override
        {
            auto it = groups.find(groupId);
            if (it == groups.end()) {
                return false;
            }

            profile = it->second;
            return true;
        }
        /**
         * @brief No local group affiliation is known.
         * @param peerId Host peer ID.
         * @param suid Source SUID.
         * @param own Flag indicating the source is homed here.
         * @returns uint32_t Always 0.
         */
        uint32_t localGroupAffiliation(uint32_t peerId, const network::roaming::SUID& suid, bool own) override
        {
            (void)peerId;
            (void)suid;
            (void)own;
            return 0U;
        }
        /**
         * @brief No local group peers are known.
         * @param groupId Group ID.
         * @returns std::vector<uint32_t> Always empty.
         */
        std::vector<uint32_t> localGroupPeers(uint32_t groupId) override
        {
            (void)groupId;
            return std::vector<uint32_t>();
        }
        /**
         * @brief Ignored.
         * @param msg Emergency message.
         * @param hostPeers Host peers.
         */
        void groupEmergency(const network::roaming::SuppDataMessage& msg, const std::vector<uint32_t>& hostPeers) override
        {
            (void)msg;
            (void)hostPeers;
        }
        /**
         * @brief Runs the service clocks.
         * @param nowMs Absolute time in milliseconds.
         */
        void clock(uint64_t nowMs)
        {
            mobility.clock(nowMs);
            sd.clock(nowMs);
        }

        network::P25RoamingService mobility;            //!< Mobility service.
        network::P25RoamingSuppDataService sd;          //!< Supplementary data service.
        std::set<uint32_t> authorized;                  //!< Home RID ACL.
        std::set<uint32_t> disabled;                    //!< Home RID ACL entries that are present but disabled.
        std::unordered_map<uint32_t, uint32_t> localPeers;  //!< Home-site registrations.
        std::map<uint32_t, network::roaming::GroupServiceProfile> groups;   //!< Groups homed here.
        std::unordered_map<uint64_t, Delivery> links;   //!< Wired links by link key.
        std::unordered_map<uint64_t, network::P25RoamingLink> routes;   //!< SUID routes.
        uint32_t routeSets;                             //!< Number of SUID route writes (location changes).

    private:
        Fabric& m_fabric;
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One dvmhost site: a production RoamingClient with recording callbacks.
     * @ingroup fne_network
     */
    class FabricHost {
    public:
        /**
         * @brief Initializes a new instance of the FabricHost class.
         * @param servingRfss This site's RFSS identity.
         */
        explicit FabricHost(const network::roaming::RfssIdentity& servingRfss) :
            client(5000U),
            serving(servingRfss),
            capable(true),
            registered(),
            outcomes(),
            profiles(),
            homeDeregs(),
            regCmds(0U),
            presenceChecks(0U),
            deliver(nullptr)
        {
            client.setContextProvider([this](network::roaming::RfssIdentity& out) {
                out = serving;
                return capable;
            });
            client.setSender([this](uint8_t subFunc, const uint8_t* data, uint32_t length) {
                if (deliver != nullptr) {
                    deliver(subFunc, data, length);
                }
                return true;
            });
            client.setOutcomeCallback([this](const network::roaming::SUID& suid, p25::RoamingClient::Outcome outcome,
                const p25::RoamingClient::Profile& profile, bool onAir) {
                (void)onAir;
                outcomes.push_back(outcome);
                profiles.push_back(profile);
                if (outcome == p25::RoamingClient::Outcome::SUCCESS) {
                    registered.insert(suid.pack());
                    return true;
                }
                return false;
            });
            client.setHomeDeregCallback([this](const network::roaming::SUID& suid, uint8_t qualifier) {
                homeDeregs.push_back(qualifier);
                return registered.erase(suid.pack()) > 0U;
            });
            client.setRegCmdCallback([this](const network::roaming::SUID& suid) {
                regCmds++;
                return registered.count(suid.pack()) > 0U;
            });
            client.setPresenceCheckCallback([this](const network::roaming::SUID& suid) {
                presenceChecks++;
                return registered.count(suid.pack()) > 0U;
            });
        }
        FabricHost(const FabricHost&) = delete;
        FabricHost& operator=(const FabricHost&) = delete;

        p25::RoamingClient client;                      //!< Roaming client.
        network::roaming::RfssIdentity serving;         //!< Serving RFSS identity.
        bool capable;                                   //!< Flag indicating the FNE link is roaming capable.
        std::set<uint64_t> registered;                  //!< SUs admitted on air.
        std::vector<p25::RoamingClient::Outcome> outcomes;  //!< Registration outcomes.
        std::vector<p25::RoamingClient::Profile> profiles;  //!< Profiles given with the registration outcomes.
        std::vector<uint8_t> homeDeregs;                //!< Home Deregistration qualifiers received.
        uint32_t regCmds;                               //!< U_REG_CMD sends.
        uint32_t presenceChecks;                        //!< Radio Checks aired for Confirmed query presence checks.
        Delivery deliver;                               //!< Delivery toward the FNE.
    };

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Wires an FNE-to-FNE link in both directions.
     * @param fabric Fabric.
     * @param a First FNE.
     * @param aLink Link as the first FNE sees it.
     * @param b Second FNE.
     * @param bLink Link as the second FNE sees it.
     * @param aName Name of the first FNE.
     * @param bName Name of the second FNE.
     */
    inline void wire(Fabric& fabric, FabricFne& a, const network::P25RoamingLink& aLink, FabricFne& b, const network::P25RoamingLink& bLink,
        const std::string& aName, const std::string& bName)
    {
        FabricFne* pa = &a;
        FabricFne* pb = &b;
        a.links[aLink.key()] = fabric.wire(aName + ">" + bName, [pb, bLink](uint8_t s, const uint8_t* d, uint32_t l) { pb->receive(bLink, s, d, l); });
        b.links[bLink.key()] = fabric.wire(bName + ">" + aName, [pa, aLink](uint8_t s, const uint8_t* d, uint32_t l) { pa->receive(aLink, s, d, l); });
    }

    /**
     * @brief Wires a host-to-FNE link in both directions.
     * @param fabric Fabric.
     * @param fne FNE.
     * @param link Link as the FNE sees it.
     * @param host Host.
     * @param fneName Name of the FNE.
     * @param hostName Name of the host.
     */
    inline void wireHost(Fabric& fabric, FabricFne& fne, const network::P25RoamingLink& link, FabricHost& host, const std::string& fneName,
        const std::string& hostName)
    {
        FabricFne* pf = &fne;
        FabricHost* ph = &host;
        fne.links[link.key()] = fabric.wire(fneName + ">" + hostName, [ph](uint8_t s, const uint8_t* d, uint32_t l) { ph->client.processMessage(s, d, l); });
        host.deliver = fabric.wire(hostName + ">" + fneName, [pf, link](uint8_t s, const uint8_t* d, uint32_t l) { pf->receive(link, s, d, l); });
    }

    /**
     * @brief Reads the transaction ID of an encoded message.
     * @param d Datagram.
     * @returns uint32_t Transaction ID (0 when too short).
     */
    inline uint32_t txnOf(const Datagram& d)
    {
        if (d.bytes.size() < 6U) {
            return 0U;
        }

        return ((uint32_t)d.bytes[2U] << 24) | ((uint32_t)d.bytes[3U] << 16) | ((uint32_t)d.bytes[4U] << 8) | d.bytes[5U];
    }
} // namespace roamfabric

#endif // __P25_ROAMING_FABRIC_H__
