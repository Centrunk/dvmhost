// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Modem Host Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @file P25RoamingGroupClient.h
 * @ingroup host_lookups
 * @file P25RoamingGroupClient.cpp
 * @ingroup host_lookups
 */
#if !defined(__P25_ROAMING_GROUP_CLIENT_H__)
#define __P25_ROAMING_GROUP_CLIENT_H__

#include "Defines.h"
#include "common/network/P25Roaming.h"

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <random>
#include <vector>

namespace p25
{
    namespace lookups
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Implements a dvmhost site's side of group mobility for groups homed in another system: it reports each
         *  unit's affiliation to such a group to the site's FNE by the group's SGID and the unit's registration identity,
         *  holds an on-air affiliation pending until the FNE answers with the group's registration status, refreshes the
         *  report while the unit stays affiliated, reports again after the FNE link returns, and reports a removal when
         *  the local affiliation is gone. It owns no sockets; Control supplies the callbacks.
         * @ingroup host_lookups
         */
        class HOST_SW_API P25RoamingGroupClient {
        public:
            /**
             * @brief Result of an affiliation request to a group homed in another system.
             */
            enum class AffResult : uint8_t {
                REGISTERED,                             //!< The group is registered: accept on air now.
                PENDING,                                //!< Reported; the outcome arrives through the outcome callback.
                CONFLICT,                               //!< Another such group holds the same local talkgroup at this site.
                NOT_CAPABLE                             //!< No roaming-capable FNE link or an invalid identity.
            };

            /**
             * @brief Initializes a new instance of the P25RoamingGroupClient class.
             * @param timeoutMs Time to wait for the FNE's answer to a report, in milliseconds.
             */
            explicit P25RoamingGroupClient(uint32_t timeoutMs = network::roaming::ROAM_DEFAULT_HOME_TIMEOUT_MS);

            /**
             * @brief Sets the time to wait for the FNE's answer to a report.
             * @param ms Time in milliseconds (0 restores the default).
             */
            void setTimeout(uint32_t ms);
            /**
             * @brief Sets the callback that reports whether the FNE link negotiated P25 roaming.
             * @param provider Callback filling the serving RFSS identity; returns true if the link is roaming capable.
             */
            void setContextProvider(std::function<bool(network::roaming::RfssIdentity&)>&& provider);
            /**
             * @brief Sets the callback that sends an encoded ROAMING message to the FNE.
             * @param sender Callback taking the sub-function, message bytes and length; returns true if sent.
             */
            void setSender(std::function<bool(uint8_t, const uint8_t*, uint32_t)>&& sender);
            /**
             * @brief Sets the callback that answers a pending affiliation on air. It is called without the client's lock.
             * @param callback Callback taking the WUID, local talkgroup, SGID, group status
             *  (network::roaming::RoamGroupStatus::E) and group service profile (all defaults unless REGISTERED); returns
             *  true if the unit was accepted on air.
             */
            void setOutcomeCallback(std::function<bool(uint32_t, uint32_t, const network::roaming::SGID&, uint8_t,
                const network::roaming::GroupServiceProfile&)>&& callback);
            /**
             * @brief Sets the callback that releases an accepted affiliation whose group registration ended. It is called
             *  without the client's lock.
             * @param callback Callback taking the WUID, local talkgroup, SGID and group status
             *  (network::roaming::RoamGroupStatus::E).
             */
            void setLostCallback(std::function<void(uint32_t, uint32_t, const network::roaming::SGID&, uint8_t)>&& callback);
            /**
             * @brief Sets the callback that checks whether a unit still holds its local affiliation under the registration
             *  identity it was reported by. It is called without the client's lock.
             * @param callback Callback taking the WUID, local talkgroup and SUID; returns true if still held.
             */
            void setHoldsCallback(std::function<bool(uint32_t, uint32_t, const network::roaming::SUID&)>&& callback);

            /**
             * @brief Requests an affiliation of a unit to a group homed in another system.
             * @param wuid Working unit ID at this site.
             * @param suid Registration identity of the unit.
             * @param sgid Group homed in another system.
             * @param wgid Local talkgroup that serves the group at this site.
             * @returns AffResult Result.
             */
            AffResult affiliate(uint32_t wuid, const network::roaming::SUID& suid, const network::roaming::SGID& sgid, uint32_t wgid);
            /**
             * @brief Releases a unit's affiliation (pending or accepted) and reports its removal.
             * @param wuid Working unit ID at this site.
             * @returns bool True if the unit held one; otherwise, false.
             */
            bool release(uint32_t wuid);
            /**
             * @brief Gets the group a unit is accepted on, with its status and group service profile.
             * @param wuid Working unit ID at this site.
             * @param wgid Local talkgroup the unit transmits on.
             * @param[out] sgid Group homed in another system.
             * @param[out] status Group status (network::roaming::RoamGroupStatus::E).
             * @param[out] profile Group service profile (all defaults unless REGISTERED).
             * @returns bool True if the unit is accepted on a group homed in another system on that talkgroup; otherwise,
             *  false.
             */
            bool acceptedGroup(uint32_t wuid, uint32_t wgid, network::roaming::SGID& sgid, uint8_t& status,
                network::roaming::GroupServiceProfile& profile) const;
            /**
             * @brief Checks whether a unit's affiliation is pending.
             * @param wuid Working unit ID at this site.
             * @returns bool True if pending; otherwise, false.
             */
            bool isPending(uint32_t wuid) const;
            /**
             * @brief Gets the last status the FNE gave for a group.
             * @param sgid Group homed in another system.
             * @param[out] status Group status (network::roaming::RoamGroupStatus::E).
             * @returns bool True if the client holds the group and the FNE answered for it; otherwise, false.
             */
            bool groupStatus(const network::roaming::SGID& sgid, uint8_t& status) const;
            /**
             * @brief Checks whether a local talkgroup already serves, at this site, a group homed in another system other
             *  than the named one (accepted or pending).
             * @param wgid Local talkgroup.
             * @param sgid Group that may use the talkgroup.
             * @returns bool True if another group homed elsewhere holds the talkgroup; otherwise, false.
             */
            bool servesOtherGroup(uint32_t wgid, const network::roaming::SGID& sgid) const;
            /**
             * @brief Finds the local talkgroup on which units of this site hold a group homed in another system.
             * @param sgid Group homed in another system.
             * @param[out] wgid Local talkgroup serving the group.
             * @returns bool True if at least one unit's affiliation to the group is accepted here; otherwise, false.
             */
            bool heldGroup(const network::roaming::SGID& sgid, uint32_t& wgid) const;

            /**
             * @brief Processes a ROAM_HOST_GRP_AFFIL_RSP, ROAM_HOST_GRP_STATUS or ROAM_GEN_RSP from the FNE.
             * @param subFunc ROAMING sub-function.
             * @param[in] data Message bytes.
             * @param length Message length in bytes.
             */
            void processMessage(uint8_t subFunc, const uint8_t* data, uint32_t length);
            /**
             * @brief Sets the groups homed in other systems this site holds without an affiliated unit (a host with no
             *  control channel). Each is reported under its own identity (the group's WACN ID and System ID, Group ID as
             *  Unit ID), refreshed and reported again after the FNE link returns like an accepted unit; a group taken
             *  out lapses at the FNE's report expiry. Answers for these groups are not used.
             * @param groups Groups homed in other systems.
             */
            void setInterest(const std::vector<network::roaming::SGID>& groups);
            /**
             * @brief Updates timers by the passed number of milliseconds.
             * @param ms Elapsed time in milliseconds.
             */
            void clock(uint32_t ms);

        private:
            /**
             * @brief Group homed in another system that units at this site are affiliated to or pending on.
             */
            struct Group {
                network::roaming::SGID sgid;            //!< Group homed in another system.
                uint32_t wgid = 0U;                     //!< Local talkgroup serving the group.
                uint8_t status = 0U;                    //!< Last group status from the FNE (network::roaming::RoamGroupStatus::E).
                bool answered = false;                  //!< The FNE gave a status other than REGISTERING.
                network::roaming::GroupServiceProfile profile;  //!< Group service profile (defaults unless REGISTERED).
            };
            /**
             * @brief Unit affiliated to, or pending on, a group homed in another system.
             */
            struct Unit {
                uint32_t wuid = 0U;                     //!< Working unit ID at this site.
                network::roaming::SUID suid;            //!< Registration identity the unit is reported by.
                network::roaming::SGID sgid;            //!< Group homed in another system.
                uint32_t wgid = 0U;                     //!< Local talkgroup serving the group.
                bool accepted = false;                  //!< Accepted on air; otherwise, pending.
                uint32_t txnId = 0U;                    //!< Transaction ID of the last report.
                uint32_t elapsedMs = 0U;                //!< Time waited for the answer while pending.
                uint32_t refreshMs = 0U;                //!< Time until the next refresh report while accepted.
            };
            /**
             * @brief Outcome or loss to deliver to Control without the lock.
             */
            struct Delivery {
                Unit unit;                              //!< Unit, removed from the table.
                uint8_t status = 0U;                    //!< Group status (network::roaming::RoamGroupStatus::E).
                network::roaming::GroupServiceProfile profile;  //!< Group service profile with the status.
            };
            typedef std::vector<std::function<void()>> ActionList;

            mutable std::mutex m_mutex;
            uint32_t m_timeoutMs;
            bool m_linkDown;                            //!< The link was seen not roaming capable; report again when it returns.
            uint32_t m_reconcileMs;                     //!< Time until the next local affiliation check.
            std::map<uint64_t, Group> m_groups;         //!< Keyed by packed SGID.
            std::map<uint32_t, Unit> m_units;           //!< Keyed by WUID.
            std::vector<network::roaming::SGID> m_interest; //!< Groups held without an affiliated unit.
            uint32_t m_interestRefreshMs;               //!< Time until the next report of the held groups.
            std::mt19937 m_random;
            std::function<bool(network::roaming::RfssIdentity&)> m_provider;
            std::function<bool(uint8_t, const uint8_t*, uint32_t)> m_sender;
            std::function<bool(uint32_t, uint32_t, const network::roaming::SGID&, uint8_t, const network::roaming::GroupServiceProfile&)> m_outcome;
            std::function<void(uint32_t, uint32_t, const network::roaming::SGID&, uint8_t)> m_lost;
            std::function<bool(uint32_t, uint32_t, const network::roaming::SUID&)> m_holds;

            /**
             * @brief Gets whether the FNE link negotiated P25 roaming.
             * @returns bool True if roaming capable; otherwise, false.
             */
            bool capable() const;
            /**
             * @brief Generates a transaction ID.
             * @returns uint32_t Non-zero transaction ID.
             */
            uint32_t nextTxnId();
            /**
             * @brief Queues a report or removal for a unit (caller holds m_mutex).
             * @param actions Action list.
             * @param subFunc ROAM_HOST_GRP_AFFIL or ROAM_HOST_GRP_UNAFFIL.
             * @param unit Unit; a report stores its new transaction ID.
             */
            void queueReport(ActionList& actions, uint8_t subFunc, Unit& unit);
            /**
             * @brief Removes a unit and drops its group when no unit references it (caller holds m_mutex).
             * @param wuid Working unit ID.
             * @returns Unit The removed unit.
             */
            Unit eraseUnit(uint32_t wuid);
            /**
             * @brief Applies a group status: resolves every pending unit of the group once the status is final, and
             *  collects accepted units whose registration ended (caller holds m_mutex).
             * @param actions Action list.
             * @param key Packed SGID.
             * @param[out] outcomes Pending units to answer.
             * @param[out] lost Accepted units to release.
             */
            void applyStatus(ActionList& actions, uint64_t key, std::vector<Delivery>& outcomes, std::vector<Delivery>& lost);
            /**
             * @brief Delivers outcomes and losses to Control without the lock, then keeps accepted units.
             * @param outcomes Pending units to answer.
             * @param lost Accepted units to release.
             */
            void deliver(std::vector<Delivery>& outcomes, std::vector<Delivery>& lost);
            /**
             * @brief Checks whether a group status ends a registration.
             * @param status Group status (network::roaming::RoamGroupStatus::E).
             * @returns bool True for DISALLOWED, UNKNOWN, UNSUPPORTED, HOME_DEREGISTERED and REJECTED; otherwise, false.
             */
            static bool terminal(uint8_t status);
            /**
             * @brief Runs deferred actions (no lock held).
             * @param actions Action list.
             */
            static void runActions(ActionList& actions);
        };
    } // namespace lookups
} // namespace p25

#endif // __P25_ROAMING_GROUP_CLIENT_H__
