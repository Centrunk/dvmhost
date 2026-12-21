// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @file P25RoamingService.h
 * @ingroup fne_network
 * @file P25RoamingService.cpp
 * @ingroup fne_network
 */
#if !defined(__FNE_P25_ROAMING_SERVICE_H__)
#define __FNE_P25_ROAMING_SERVICE_H__

#include "fne/Defines.h"
#include "fne/network/P25RoamingConfig.h"
#include "fne/network/P25RoamingStateFile.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingTransaction.h"

#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <random>
#include <set>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace network
{
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /**
     * @brief Group Serving Registration state of a group homed in another system, held by the serving FNE
     *  (TIA-102.BACA-B 5.4, 5.5.1).
     * @ingroup fne_network
     */
    namespace GroupRegState {
        /** @brief Group Registration State */
        enum E : uint8_t {
            REGISTERING = 0U,                           //!< Serving Registration sent; no answer yet
            REGISTERED = 1U,                            //!< The group home accepted; the profile is valid and is refreshed
                                                        //!<  before expiry (a refresh may be in flight)
            UNREACHABLE = 2U,                           //!< Timeout, no link toward the group home, or registration lapsed;
                                                        //!<  retried no sooner than RetryTime (BACA 5.5.1(4), 5.5 Gen Req 10)
            DISALLOWED = 3U,                            //!< MME_SG_REG_DISALLOWED; no retry until a new trigger (BACA 5.5.1(3c))
            UNKNOWN = 4U,                               //!< MME_SG_UNKNOWN; no further attempt while the interest lasts
                                                        //!<  (BACA 5.5.1(3b))
            UNSUPPORTED = 5U,                           //!< GEN_PROC_UNSUPPORTED from the group home or a link toward it;
                                                        //!<  no retry until a new trigger
            HOME_DEREGISTERED = 6U                      //!< The group home deregistered the group; no retry until a new
                                                        //!<  trigger (BACA 5.5.5)
        };
    }

    /**
     * @brief Most records one link may hold in each table of the P25RoamingService that a peer grows by its own
     *  requests: open forwarded transactions that arrived on the link, served-roamer records and group transit records
     *  behind it, and the group affiliation reports of one host peer. It is eight times the 2047 foreign SUs one peer
     *  may announce (fne_lookups::FOREIGN_MAX_SUIDS_PER_PEER), so a site full of roamers and their refreshes never
     *  reaches it, while a peer flooding requests holds a bounded few megabytes per table. A request past it is
     *  refused as one without a route would be.
     * @ingroup fne_network
     */
    const uint32_t ROAM_MAX_LINK_RECORDS = 16384U;

    /**
     * @brief Most registrations an FNE sends again per clock() after a link toward another system comes up (the FNE
     *  clocks its roaming services every 100 ms, so at most 80 a second); the rest wait for the following clocks.
     * @ingroup fne_network
     */
    const uint32_t ROAM_RESYNC_PER_TICK = 8U;

    /**
     * @brief Most answers to ROAMING requests one FNE roaming service keeps for retransmitted requests (twice
     *  ROAM_MAX_LINK_RECORDS); the oldest is dropped first.
     * @ingroup fne_network
     */
    const uint32_t ROAM_FNE_ANSWER_CACHE_MAX = 32768U;

    /**
     * @brief Time in milliseconds a system WUID stays reserved for its roaming unit after the site host serving the unit
     *  goes down or logs in again (4 hours, the shortest WUID validity a host can be configured with). Within it the
     *  host's resynchronisation, or the unit registering anywhere in the system, takes the same WUID back; past it the
     *  WUID is free again.
     * @ingroup fne_network
     */
    const uint64_t ROAM_WUID_ORPHAN_HOLD_MS = 14400000U;

    /**
     * @brief Time in milliseconds after the roaming service starts during which an FNE with a system WUID pool makes no
     *  new WUID assignment (60 s): a host's link ping (10 s), its reconnect retry (10 s), its RetryTime hold before
     *  the resynchronisation (10 s) and one round trip to the home (up to 10 s), with 20 s of margin; the same as the
     *  dead-master timeout. Within it a Confirmed Serving Registration of a unit with no WUID is answered
     *  RoamResult::DVM_RETRY_LATER and not relayed, while the sites' resynchronisation teaches the FNE the WUIDs they
     *  hold.
     * @ingroup fne_network
     */
    const uint64_t ROAM_WUID_STARTUP_HOLD_MS = 60000U;

    /**
     * @brief Deferred sends and host updates a roaming service runs with runActions() after its lock is released.
     * @ingroup fne_network
     */
    typedef std::vector<std::function<void()>> ActionList;

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Identifies one FNE link that may carry P25 ROAMING messages.
     * @ingroup fne_network
     */
    struct HOST_SW_API P25RoamingLink {
        uint32_t peerId = 0U;                           //!< Downstream peer ID, the upstream PeerNetwork's own peer ID, or
                                                        //!<  for an ISSI gateway link the remote system key
                                                        //!<  (roaming::SUID::systemKey()).
        bool upstream = false;                          //!< True for an upstream master link (PeerNetwork), and for an ISSI
                                                        //!<  gateway link, which like it leads to another system rather than
                                                        //!<  to a downstream peer.
        bool gateway = false;                           //!< True for an ISSI gateway link: the virtual link to one remote
                                                        //!<  ISSI system, carried in ROAM_ISGW_ENVELOPE through whichever
                                                        //!<  ISSI gateway is active when a message is sent (upstream is set
                                                        //!<  as well).

        /**
         * @brief Checks whether the link names a peer.
         * @returns bool True if the peer ID is non-zero; otherwise, false.
         */
        bool valid() const { return peerId != 0U; }
        /**
         * @brief Compares two links.
         * @param other Link to compare.
         * @returns bool True if both fields are equal; otherwise, false.
         */
        bool operator==(const P25RoamingLink& other) const
        {
            return peerId == other.peerId && upstream == other.upstream && gateway == other.gateway;
        }
        /**
         * @brief Compares two links.
         * @param other Link to compare.
         * @returns bool True if any field differs; otherwise, false.
         */
        bool operator!=(const P25RoamingLink& other) const { return !(*this == other); }
        /**
         * @brief Packs the link into a map key.
         * @returns uint64_t (gateway << 33) | (upstream << 32) | peerId.
         */
        uint64_t key() const { return (gateway ? 0x200000000ULL : 0ULL) | (upstream ? 0x100000000ULL : 0ULL) | (uint64_t)peerId; }
        /**
         * @brief Rebuilds a link from its map key.
         * @param key Map key (see key()).
         * @returns P25RoamingLink Link.
         */
        static P25RoamingLink ofKey(uint64_t key)
        {
            P25RoamingLink link;
            link.peerId = (uint32_t)(key & 0xFFFFFFFFULL);
            link.upstream = (key & 0x100000000ULL) != 0U;
            link.gateway = (key & 0x200000000ULL) != 0U;
            return link;
        }
        /**
         * @brief Makes the ISSI gateway link of a remote system.
         * @param netId Remote system WACN ID.
         * @param sysId Remote system System ID.
         * @returns P25RoamingLink ISSI gateway link.
         */
        static P25RoamingLink issiGateway(uint32_t netId, uint32_t sysId)
        {
            P25RoamingLink link;
            link.peerId = roaming::SUID::systemKey(netId, sysId);
            link.upstream = true;
            link.gateway = true;
            return link;
        }
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Interface through which the P25RoamingService reaches FNE networking and lookup state.
     * @ingroup fne_network
     */
    class HOST_SW_API P25RoamingServiceHost {
    public:
        /**
         * @brief Finalizes a instance of the P25RoamingServiceHost class.
         */
        virtual ~P25RoamingServiceHost() = default;

        /**
         * @brief Sends an encoded ROAMING message on a link.
         * @param link Destination link.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Encoded message.
         * @param length Message length in bytes.
         * @returns bool True if sent; otherwise, false.
         */
        virtual bool sendRoaming(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length) = 0;
        /**
         * @brief Checks the home RID ACL (BACA 5.5 Gen Req 3).
         * @param unitId Home Unit ID.
         * @returns bool True if the unit is in the RID ACL and enabled; otherwise, false.
         */
        virtual bool isHomeUnitAuthorized(uint32_t unitId) = 0;
        /**
         * @brief Finds the home site (host peer) where a home unit holds a P25 registration. Radios of other
         *  protocols may share the unit number, so only a P25-tagged unit registration counts.
         * @param unitId Home Unit ID.
         * @returns uint32_t Host peer ID, or 0 when not P25-registered on a home site.
         */
        virtual uint32_t findLocalUnitPeer(uint32_t unitId) = 0;
        /**
         * @brief Removes a home unit's registration at a home site.
         * @param peerId Host peer ID.
         * @param unitId Home Unit ID.
         */
        virtual void removeLocalUnitRegistration(uint32_t peerId, uint32_t unitId) = 0;
        /**
         * @brief Points the unit route for a SUID at a link. Called with the P25RoamingService mutex held: it must not
         *  call back into a roaming service or take any lock other than a leaf lock.
         * @param suid Subscriber SUID.
         * @param link Next-hop link.
         */
        virtual void setUnitRoute(const roaming::SUID& suid, const P25RoamingLink& link) = 0;
        /**
         * @brief Removes the unit route for a SUID when it uses the link. Called with the P25RoamingService mutex held:
         *  it must not call back into a roaming service or take any lock other than a leaf lock.
         * @param suid Subscriber SUID.
         * @param link Next-hop link.
         */
        virtual void eraseUnitRoute(const roaming::SUID& suid, const P25RoamingLink& link) = 0;
        /**
         * @brief Looks up a group of this system in its group directory (BACA 2.1.3.1.2) and builds the group service
         *  profile the group home returns. The default knows no group, so every group is answered MME_SG_UNKNOWN.
         * @param groupId Group ID of this system (16-bit).
         * @param[out] profile Group service profile; written only when the group is homed here.
         * @returns bool True if the group is homed here; otherwise, false.
         */
        virtual bool findHomeGroup(uint32_t groupId, roaming::GroupServiceProfile& profile)
        {
            (void)groupId;
            (void)profile;
            return false;
        }
        /**
         * @brief Gets the unit-to-unit service profile this home states for one of its units (BACA 3.8.2). The default
         *  states nothing, which BACA reads as no unit-to-unit permission (3.8.2.5) and default values otherwise.
         * @param unitId Home Unit ID.
         * @returns roaming::UnitProfile Unit service profile.
         */
        virtual roaming::UnitProfile homeUnitProfile(uint32_t unitId) { (void)unitId; return roaming::UnitProfile(); }
        /**
         * @brief Checks whether the home RID ACL lists one of its units at all, enabled or not. A listed unit that is
         *  not authorized is known but refused (MME_SU_REG_DISALLOWED, BACA 5.5.1(2b)(i)(3)); an unlisted one is not a
         *  unit of this home (BACA 5.5 Gen Req 3). The default knows only the authorized units.
         * @param unitId Home Unit ID.
         * @returns bool True if the RID ACL lists the unit; otherwise, false.
         */
        virtual bool isHomeUnitKnown(uint32_t unitId) { return isHomeUnitAuthorized(unitId); }
        /**
         * @brief Rate-limits the warning for P25 roaming input from a peer that is dropped or refused (shared with the
         *  FNE's other P25 roaming ingress drops). Called with no roaming service lock held. The default logs every one.
         * @param peerId Peer ID.
         * @param[out] suppressed Number of such warnings for the peer suppressed since the last one logged.
         * @returns bool True if the warning should be logged now; otherwise, false.
         */
        virtual bool ingressDropWarn(uint32_t peerId, uint32_t& suppressed) { (void)peerId; suppressed = 0U; return true; }
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Implements the FNE side of P25 unit mobility (TIA-102.BACA-B Home and Serving RFSS functions carried
     *  over DVM ROAMING messages): routing, transactions, home location and served-roamer tables.
     *
     *  Threads and lock order: any FNE thread may call in. One mutex guards all state; sends and host updates are
     *  queued and run after it is released, so the service calls nothing that can reach another roaming service or
     *  a TrafficNetwork lock while it holds the mutex. The one exception is the home-side SUID route
     *  (P25RoamingServiceHost::setUnitRoute and eraseUnitRoute), changed while the mutex is held so that the route
     *  always follows the order in which the home location table changed; the host implementation touches only the
     *  UnitRouteRegistry, whose own mutex is a leaf. The order is P25RoamingService mutex -> UnitRouteRegistry mutex.
     *  The call, group call and supplementary data services consult this service while holding their own mutex
     *  (their mutex -> P25RoamingService mutex), never the reverse.
     * @ingroup fne_network
     */
    class HOST_SW_API P25RoamingService {
    public:
        /**
         * @brief Home location record of a home SU served elsewhere (BACA 5.5.1).
         * @ingroup fne_network
         */
        struct HomeRecord {
            roaming::SUID suid;                         //!< Home SU.
            roaming::RfssIdentity serving;              //!< Serving RFSS identity.
            P25RoamingLink link;                        //!< Link toward the serving RFSS.
            uint64_t expiresAtMs = 0U;                  //!< Record expiry time in milliseconds.
            uint32_t lastTxnId = 0U;                    //!< Transaction ID of the registration that created or refreshed the record.
            roaming::UnitProfile profile;               //!< Unit service profile given with the registration.
            bool restored = false;                      //!< Flag indicating the record was restored from the home state file
                                                        //!<  and its link has not logged in since: it is not routed to, sends
                                                        //!<  nothing toward its link and is not returned by homeRecord(), but
                                                        //!<  still holds the unit's location (see loadState()).
        };

        /**
         * @brief Served-roamer record for a roamer registered behind this FNE.
         * @ingroup fne_network
         */
        struct ServingRecord {
            roaming::SUID suid;                         //!< Roaming SU.
            P25RoamingLink link;                        //!< Link toward the serving host.
            P25RoamingLink homeLink;                    //!< Link the accepted Serving Registration was forwarded toward the
                                                        //!<  home on; the home's requests for the SU arrive only on it.
            uint64_t requestSeq = 0U;                   //!< Arrival order of the Serving Registration that created the record.
            roaming::RfssIdentity serving;              //!< Serving RFSS identity the Serving Registration named.
            bool hasProfile = false;                    //!< Flag indicating the home gave a unit service profile.
            roaming::UnitProfile profile;               //!< Unit service profile from the home (BACA defaults when absent).
            uint32_t wuid = 0U;                         //!< System WUID assigned to the SU (filled by servingRecord() and
                                                        //!<  servingRecords(); 0 when this FNE assigns none to it).
        };

        /**
         * @brief Group home record: one serving RFSS registered for a group homed here (BACA 2.1.3.1.2, 5.5.1(2a ii)).
         *  The group home keeps one record per serving RFSS and never learns individual affiliations.
         * @ingroup fne_network
         */
        struct GroupHomeRecord {
            roaming::SGID sgid;                         //!< Group homed in this system.
            roaming::RfssIdentity serving;              //!< Registered serving RFSS.
            P25RoamingLink link;                        //!< Link toward the serving RFSS.
            uint64_t expiresAtMs = 0U;                  //!< Record expiry time in milliseconds.
            uint32_t lastTxnId = 0U;                    //!< Transaction ID of the registration that created or refreshed the record.
        };

        /**
         * @brief Group serving record: this FNE's interest in, and Serving Registration of, a group homed in another
         *  system (BACA 2.1.3.1.2, 5.5.1).
         * @ingroup fne_network
         */
        struct GroupServingRecord {
            roaming::SGID sgid;                         //!< Group homed in another system.
            uint8_t state = GroupRegState::REGISTERING; //!< Registration state (GroupRegState::E).
            P25RoamingLink link;                        //!< Link toward the group home the last Serving Registration used.
            P25RoamingLink homeLink;                    //!< Link the group home's last successful answer arrived on (invalid
                                                        //!<  until one does); the group home's requests arrive only on it.
            uint32_t txnId = 0U;                        //!< Transaction ID of the open Serving Registration, or 0.
            uint64_t expiresAtMs = 0U;                  //!< Expiry of the group home's registration in milliseconds (REGISTERED).
            uint64_t refreshAtMs = 0U;                  //!< Time of the next refresh in milliseconds (REGISTERED).
            uint64_t retryAtMs = 0U;                    //!< Earliest retry time in milliseconds (UNREACHABLE).
            roaming::GroupServiceProfile profile;       //!< Group service profile returned by the group home (REGISTERED).
            std::set<uint64_t> members;                 //!< Affiliated units at this FNE's peers, (peer ID << 32) | Unit ID.
            std::set<uint64_t> announcedBy;             //!< Packed SGIDs of registered groups whose profile names this group
                                                        //!<  as their announcement group (BACA 5.5.1(3a)).
            uint64_t announcementGroup = 0U;            //!< Packed SGID of the announcement group this group's profile names
                                                        //!<  and this record holds interest in, or 0.
            uint32_t resyncs = 0U;                      //!< Serving Registrations of the group sent again after a link came
                                                        //!<  up and accepted so far; a Group SD interest registration that
                                                        //!<  depends on the group's is sent again when this grows.
        };

        /**
         * @brief Transit record: a serving RFSS whose group Serving Registration this FNE relayed toward the group home,
         *  used to route the group home's requests back toward that serving RFSS.
         * @ingroup fne_network
         */
        struct GroupTransitRecord {
            roaming::SGID sgid;                         //!< Group homed in another system.
            roaming::RfssIdentity serving;              //!< Registered serving RFSS.
            P25RoamingLink link;                        //!< Link toward the serving RFSS.
            P25RoamingLink homeLink;                    //!< Link the accepted registration was forwarded toward the group
                                                        //!<  home on; the group home's requests arrive only on it.
            uint64_t expiresAtMs = 0U;                  //!< Expiry of the relayed registration in milliseconds.
            uint32_t resyncs = 0U;                      //!< Registrations this FNE sent again for the serving RFSS after a
                                                        //!<  link came up and the group home accepted; a Group SD interest
                                                        //!<  registration relayed for it is sent again when this grows.
        };

        /**
         * @brief Group affiliation a site host reported for one of its units to a group homed in another system. The host
         *  repeats the report while the unit stays affiliated; a report not repeated within ROAM_HOST_GRP_EXPIRY_MS is
         *  dropped as if the unit had left the group.
         * @ingroup fne_network
         */
        struct HostGroupReport {
            uint32_t peerId = 0U;                       //!< Host peer (site) that reported the affiliation.
            roaming::SUID suid;                         //!< Unit, by the registration identity this FNE knows it by.
            roaming::SGID sgid;                         //!< Group homed in another system.
            uint32_t member = 0U;                       //!< Unit ID this report holds in the group serving record's members.
            uint64_t refreshedMs = 0U;                  //!< Time of the last report in milliseconds.
        };

        /**
         * @brief Initializes a new instance of the P25RoamingService class.
         * @param host Network and lookup adapter (not owned; must outlive the service).
         */
        explicit P25RoamingService(P25RoamingServiceHost* host);
        /**
         * @brief Copy construction is disabled; the service owns a mutex and live transaction state.
         * @param other Service that would be copied.
         */
        P25RoamingService(const P25RoamingService& other) = delete;
        /**
         * @brief Copy assignment is disabled; the service owns a mutex and live transaction state.
         * @param other Service that would be copied.
         * @returns P25RoamingService& This instance.
         */
        P25RoamingService& operator=(const P25RoamingService& other) = delete;

        /**
         * @brief Sets this FNE's system identity; a zero WACN ID or System ID disables the service.
         * @param netId WACN ID.
         * @param sysId System ID.
         * @param expires Home registration lifetime in seconds.
         */
        void setIdentity(uint32_t netId, uint32_t sysId, uint32_t expires);
        /**
         * @brief Sets the system WUID pool this FNE assigns the working unit IDs of roaming units from, for the site
         *  hosts whose links negotiated system WUIDs. Changing the pool drops every assignment.
         * @param start First WUID (0 with end 0 assigns none).
         * @param end Last WUID.
         * @param orphanHoldMs Time in milliseconds a WUID stays reserved after its host link went down or logged in
         *  again.
         */
        void setWuidPool(uint32_t start, uint32_t end, uint64_t orphanHoldMs = ROAM_WUID_ORPHAN_HOLD_MS);
        /**
         * @brief Gets whether the service has a system identity.
         * @returns bool True if enabled; otherwise, false.
         */
        bool enabled() const;
        /**
         * @brief Records a link that completed login. An FNE link carrying this system's own identity is recorded as
         *  not roaming capable (exactly one FNE per system holds the identity). So is an FNE link claiming a system
         *  another link that is up already holds (the first holder keeps it; the same link logging in again replaces
         *  its own claim), and an upstream link claiming a system pinned to downstream peers
         *  (system.p25RoamingPeerSystems). A host link logging in again starts without group affiliations: the reports
         *  and affiliations it held before are dropped, and the host reports again. An FNE link recorded roaming capable
         *  (a first login or a login after the link was lost) starts the resynchronisation toward it: on the following
         *  clocks this FNE sends again, as Not Confirmed refreshes and at most ROAM_RESYNC_PER_TICK per clock, the unit
         *  Serving Registrations of its served-roamer records and the group Serving Registrations it holds or relayed
         *  whose home is reached over the link, so that a home that restarted or lost the link learns them again
         *  without anything sent on air (BACA 5.5.1(3a) lets a serving RFSS register again before expires). A record
         *  sent again within RetryTime is skipped, so a flapping link does not multiply the sends. A home location record
         *  restored from the home state file that names the link is routed over it from then on when the link may speak
         *  for its serving RFSS, and dropped when it may not (see loadState()).
         * @param link Link.
         * @param capable Flag indicating P25 roaming was negotiated on the link.
         * @param fne Flag indicating the far end is an FNE (another system) rather than a host.
         * @param netId Far-end WACN ID.
         * @param sysId Far-end System ID.
         * @param unitCall Flag indicating unit call control was negotiated on the link as well.
         * @param version ROAMING protocol version negotiated on the link.
         * @param systemWuid Flag indicating this FNE assigns the roaming WUIDs of the host behind the link (a host link
         *  with unit call control only). The system WUIDs held for units behind a host link that logs in again stay
         *  reserved for ROAM_WUID_ORPHAN_HOLD_MS.
         * @param confirmedGroup Flag indicating the confirmed group call procedures were negotiated on the link (with
         *  unit call control only).
         * @param rfssId RFSS ID a host link offered at login (its rfssConfig RFSS ID; 1 is the host's default), the
         *  only RFSS ID the host may name as its own in the messages it originates (see admitRfssClaim()); not used
         *  for an FNE link.
         * @param groupCallPermission Flag indicating the group call permission bits of the Serving Registration Response
         *  flags octet were negotiated on the link; without them the bits are never written toward it.
         * @returns bool True if the link was recorded roaming capable; false if it was not offered, or was refused (an
         *  FNE carrying this system's identity, a system already held, or a pinned system).
         */
        bool linkUp(const P25RoamingLink& link, bool capable, bool fne, uint32_t netId, uint32_t sysId, bool unitCall = false,
            uint8_t version = roaming::ROAM_VERSION, bool systemWuid = false, bool confirmedGroup = false, uint8_t rfssId = 1U,
            bool groupCallPermission = false);
        /**
         * @brief Removes a link; its pending transactions complete as FAILED (a group Serving Registration as a
         *  timeout), its served and transit records are dropped, and the group affiliations of a host link are removed.
         *  The system WUIDs of units behind it stay reserved for ROAM_WUID_ORPHAN_HOLD_MS.
         * @param link Link.
         */
        void linkDown(const P25RoamingLink& link);
        /**
         * @brief Records, once a site host's login has been answered, the roaming WUID pool it stated and whether it takes
         *  the roaming WUID ranges of this system (ROAM_HOST_WUID_RANGES), then sends the ranges this FNE knows: to the
         *  host when it takes them and there is at least one, and to every other host taking them when they changed.
         *  The ranges are this FNE's system WUID pool and the pool of every host link up that negotiated P25 roaming,
         *  joined where they overlap or adjoin and limited to ROAM_HOST_WUID_RANGES_MAX. Nothing is recorded for a link
         *  that did not negotiate roaming, an FNE link or an upstream link; their login still sends the changed ranges
         *  to the others, as it ends any pool the link stated before.
         * @param link Host link.
         * @param wuidRanges Flag indicating the host offered "wuidRanges" in its RPTC configuration.
         * @param poolStart First WUID of the roaming pool the host stated (RPTC "wuidStart"; 0 for none).
         * @param poolEnd Last WUID of the roaming pool the host stated (RPTC "wuidEnd"; 0 for none).
         */
        void hostWuidRanges(const P25RoamingLink& link, bool wuidRanges, uint32_t poolStart, uint32_t poolEnd);
        /**
         * @brief Gets the roaming WUID ranges this FNE sends its site hosts (see hostWuidRanges()).
         * @returns std::vector<roaming::WuidRange> Disjoint ranges in ascending order, at most ROAM_HOST_WUID_RANGES_MAX.
         */
        std::vector<roaming::WuidRange> wuidRanges() const;
        /**
         * @brief Gets whether a link negotiated P25 roaming.
         * @param link Link.
         * @returns bool True if capable; otherwise, false.
         */
        bool isLinkCapable(const P25RoamingLink& link) const;
        /**
         * @brief Gets whether a link negotiated P25 roaming with unit call control.
         * @param link Link.
         * @param[out] fne Flag indicating the far end is an FNE; written only on success.
         * @returns bool True if the link negotiated both; otherwise, false.
         */
        bool linkCallControl(const P25RoamingLink& link, bool& fne) const;
        /**
         * @brief Gets whether this FNE assigns the roaming WUIDs of the host behind a link.
         * @param link Link.
         * @returns bool True if the link negotiated system WUIDs; otherwise, false.
         */
        bool linkSystemWuid(const P25RoamingLink& link) const;
        /**
         * @brief Gets whether a link negotiated the confirmed group call procedures (with unit call control).
         * @param link Link.
         * @returns bool True if the link negotiated them; otherwise, false.
         */
        bool linkConfirmedGroup(const P25RoamingLink& link) const;
        /**
         * @brief Gets the system WUID assigned to a roaming SU.
         * @param suid Roaming SUID.
         * @param[out] wuid Assigned WUID; written only on success.
         * @returns bool True if the SU holds a system WUID (served, or reserved after its host link went down); otherwise,
         *  false.
         */
        bool systemWuid(const roaming::SUID& suid, uint32_t& wuid) const;
        /**
         * @brief Gets the roaming SU a system WUID is assigned to.
         * @param wuid System WUID.
         * @param[out] suid SU holding it; written only on success.
         * @param[out] reserved Optional flag indicating the WUID is only reserved, its host link having gone down or
         *  logged in again; written only on success.
         * @returns bool True if the WUID is assigned; otherwise, false.
         */
        bool systemWuidOwner(uint32_t wuid, roaming::SUID& suid, bool* reserved = nullptr) const;
        /**
         * @brief Gets the number of system WUIDs assigned or reserved.
         * @returns size_t Assigned WUID count.
         */
        size_t systemWuidCount() const;
        /**
         * @brief Frees the system WUID of a roaming SU whose site host announced that it no longer registers the SU
         *  (ANNC_SUBFUNC_UNIT_DEREG_SUID). Only a WUID held or reserved for the SU behind that host link is freed, so a
         *  late announcement from a site the SU has left does not free the WUID it holds at its new site.
         * @param link Host link the announcement arrived on.
         * @param suid Roaming SUID.
         * @returns bool True if a WUID was freed; otherwise, false.
         */
        bool releaseSystemWuid(const P25RoamingLink& link, const roaming::SUID& suid);
        /**
         * @brief Gets the ROAMING protocol version negotiated on a link; messages sent on it are encoded in this version.
         * @param link Link.
         * @returns uint8_t Negotiated version (roaming::ROAM_VERSION for a link not recorded).
         */
        uint8_t linkVersion(const P25RoamingLink& link) const;
        /**
         * @brief Gets this FNE's system identity.
         * @param[out] netId WACN ID.
         * @param[out] sysId System ID.
         * @returns bool True if the service has a system identity; otherwise, false.
         */
        bool identity(uint32_t& netId, uint32_t& sysId) const;
        /**
         * @brief Gets the home location record of a home SU served elsewhere.
         * @param suid Home SUID.
         * @param[out] record Record; written only on success.
         * @returns bool True if a record exists; otherwise, false.
         */
        bool homeRecord(const roaming::SUID& suid, HomeRecord& record) const;
        /**
         * @brief Determines whether this FNE, as home, records a home SU as served through a link. A unit that moved to
         *  another serving RFSS stays served through its previous link for as long as the Home Deregistration toward it is
         *  unanswered, since the previous serving RFSS has not released the unit before then and its tail of the call
         *  still arrives on that link.
         * @param suid Home SUID.
         * @param link Link to test.
         * @returns bool True if the home record, or an unanswered Home Deregistration of the unit, names the link; otherwise, false.
         */
        bool homeUnitServedVia(const roaming::SUID& suid, const P25RoamingLink& link) const;
        /**
         * @brief Gets the served-roamer record of a roamer registered behind this FNE.
         * @param suid Roaming SUID.
         * @param[out] record Record; written only on success.
         * @returns bool True if a record exists; otherwise, false.
         */
        bool servingRecord(const roaming::SUID& suid, ServingRecord& record) const;
        /**
         * @brief Gets the identity of the other system reached over an FNE link that negotiated P25 roaming.
         * @param link Link.
         * @param[out] netId Far-end WACN ID.
         * @param[out] sysId Far-end System ID.
         * @returns bool True if the link is an FNE link that negotiated P25 roaming with a system other than
         *  this one; otherwise, false.
         */
        bool foreignSystem(const P25RoamingLink& link, uint32_t& netId, uint32_t& sysId) const;
        /**
         * @brief Gets the link toward another P25 system: the FNE link that announced the system, otherwise the
         *  default upstream link. This is the link a request toward a home system of that identity is forwarded on.
         * @param netId WACN ID of the system.
         * @param sysId System ID of the system.
         * @param[out] link Link toward the system; written only on success.
         * @returns bool True if a link toward the system exists; false for this system's own identity or when no
         *  link reaches it.
         */
        bool systemLink(uint32_t netId, uint32_t sysId, P25RoamingLink& link) const;
        /**
         * @brief Processes one ROAMING message received on a link.
         * @param ingress Link the message arrived on.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Message bytes.
         * @param length Message length in bytes.
         * @param nowMs Current time in milliseconds.
         */
        void process(const P25RoamingLink& ingress, uint8_t subFunc, const uint8_t* data, uint32_t length, uint64_t nowMs);
        /**
         * @brief Expires forwarded transactions and home, group home and transit records, retransmits the unanswered
         *  requests this FNE originated, attempts again a Home Deregistration that timed out, sends the link
         *  resynchronisation work due, and runs the group serving timers.
         * @param nowMs Current time in milliseconds.
         */
        void clock(uint64_t nowMs);
        /**
         * @brief Sends Non-Roamed Home Deregistration for home records whose unit the RID ACL no longer authorizes (no
         *  longer listed, or disabled), and for group home records whose group left the group directory or whose
         *  serving system is no longer allowed.
         * @param nowMs Current time in milliseconds.
         */
        void revalidateHomeRecords(uint64_t nowMs);
        /**
         * @brief Records that a Radio Inhibit was sent to one of this system's units: from then on the home considers
         *  the unit radio inhibited, whether or not the unit acknowledges (TIA-102.AABD-B 13.3, 13.3.1), and reports
         *  it so in the unit's profile wherever it registers (BACA 3.8.2.15). It replaces a pending Radio Uninhibit. The
         *  record is kept across a restart only in the home state file (setStateFile()). Nothing is recorded while the
         *  service has no system identity.
         * @param unitId Unit ID of this system.
         */
        void recordRadioInhibit(uint32_t unitId);
        /**
         * @brief Records that one of this system's units acknowledged a Radio Uninhibit: the home considers it a normal
         *  unit again, with nothing pending (TIA-102.AABD-B 13.4.1).
         * @param unitId Unit ID of this system.
         */
        void recordRadioUninhibit(uint32_t unitId);
        /**
         * @brief Records a pending Radio Uninhibit for one of this system's units: an uninhibit was sent, and it stays
         *  pending until the unit acknowledges it (TIA-102.AABD-B 13.4, 13.4.1). It replaces a radio inhibited record, as
         *  a later Radio Inhibit replaces it. The unit is no longer considered radio inhibited, its profile
         *  carries no radio inhibit flag, and its next Serving Registration with presence Confirmed starts the uninhibit
         *  again (takeUninhibitRestarts()). Kept across a restart only in the home state file (setStateFile()); nothing is
         *  recorded while the service has no system identity.
         * @param unitId Unit ID of this system.
         */
        void recordRadioUninhibitPending(uint32_t unitId);
        /**
         * @brief Gets whether the home considers one of its units radio inhibited (recordRadioInhibit()).
         * @param unitId Unit ID of this system.
         * @returns bool True if the unit is recorded radio inhibited; otherwise, false.
         */
        bool isHomeUnitInhibited(uint32_t unitId) const;
        /**
         * @brief Gets whether the home holds a pending Radio Uninhibit for one of its units
         *  (recordRadioUninhibitPending()).
         * @param unitId Unit ID of this system.
         * @returns bool True if an uninhibit of the unit is pending; otherwise, false.
         */
        bool isUninhibitPending(uint32_t unitId) const;
        /**
         * @brief Takes the units whose pending Radio Uninhibit is to be started again because they made their presence
         *  known to the home (TIA-102.AABD-B 13.4.1); the supplementary data service originates each. A unit is listed
         *  once however often it registered since the last call, and not at all once its record changed.
         * @returns std::vector<roaming::SUID> Units of this system, each still pending.
         */
        std::vector<roaming::SUID> takeUninhibitRestarts();
        /**
         * @brief Handles a home SU registering on one of this system's own sites: the previous serving RFSS is
         *  deregistered (Roamed; BACA 5.1).
         * @param unitId Home Unit ID.
         * @param nowMs Current time in milliseconds.
         */
        void localRegistration(uint32_t unitId, uint64_t nowMs);
        /**
         * @brief Sends a Forced query to the serving RFSS of a home SU (operator request).
         * @param suid Home SUID.
         * @param nowMs Current time in milliseconds.
         * @returns bool True if sent; false if no home record exists.
         */
        bool forcedQuery(const roaming::SUID& suid, uint64_t nowMs);
        /**
         * @brief Gets a copy of the home location table.
         * @returns std::vector<HomeRecord> Home records.
         */
        std::vector<HomeRecord> homeRecords() const;
        /**
         * @brief Gets a copy of the served-roamer table.
         * @returns std::vector<ServingRecord> Served records.
         */
        std::vector<ServingRecord> servingRecords() const;
        /**
         * @brief Gets the number of open transactions.
         * @returns size_t Pending transaction count.
         */
        size_t pendingCount() const;
        /**
         * @brief Gets the number of registrations waiting to be sent again toward links that came up.
         * @returns size_t Resynchronisation backlog.
         */
        size_t resyncBacklog() const;

        /**
         * @brief Sets the other systems allowed to register this system's talkgroups; every other system is answered
         *  MME_SG_REG_DISALLOWED (BACA 2.1.3.1.2, 5.5.1(2b ii)).
         * @param systems Allowed serving systems and their talkgroups.
         */
        void setGroupSystems(const std::vector<P25RoamingGroupSystem>& systems);
        /**
         * @brief Sets the systems pinned to FNE links and the systems behind each (system.p25RoamingPeerSystems). Only
         *  a pinned link may hold a pinned system: the login check refuses other downstream claims, and linkUp() refuses
         *  an upstream one, as well as an upstream connection pinned to one system whose master presents another.
         * @param systems Pinned peers.
         */
        void setPinnedSystems(const std::vector<P25RoamingPeerSystem>& systems);
        /**
         * @brief Checks whether a link may speak for a P25 system, i.e. whether a roaming message arriving on the link
         *  may name the system as its serving system (or, for a message from a home toward a serving system, as its
         *  home). A host link speaks for this system only. An FNE link speaks for the one system its far end presented
         *  at login (pinned or not), and for the systems system.p25RoamingPeerSystems lists behind that link; never for
         *  this system. A link not up, or that did not negotiate roaming, speaks for none. This is local policy: the
         *  standard binds no serving identity to a link, but lets a home refuse any registration it does not authorize.
         * @param link Link the message arrived on.
         * @param netId WACN ID the message names.
         * @param sysId System ID the message names.
         * @returns bool True if the link may speak for the system; otherwise, false.
         */
        bool linkMaySpeakFor(const P25RoamingLink& link, uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Applies linkMaySpeakFor() to a message and, when refused, queues the rate-limited warning that names the
         *  peer, the system the message named and the system of the link. Changes no state; the caller answers or drops.
         * @param actions Deferred actions; the warning runs with them, after every service lock is released.
         * @param link Link the message arrived on.
         * @param subFunc ROAMING sub-function of the message.
         * @param netId WACN ID the message names.
         * @param sysId System ID the message names.
         * @returns bool True if the link may speak for the system; otherwise, false.
         */
        bool admitLinkClaim(ActionList& actions, const P25RoamingLink& link, uint8_t subFunc, uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Applies admitLinkClaim() to an RFSS a message names as its own sender (the serving RFSS of a unit
         *  Serving Registration or Deregistration, the origin of a unit call setup, the RFSS of a supplementary data
         *  tag) and, on a site host link, also requires the RFSS ID the host offered at login: a host originates
         *  messages only as the one RFSS it is. Another system's FNE fronts every RFSS of its system (and relays for
         *  the systems behind it), so its RFSS ID is not bound. Changes no state; when refused, queues the same
         *  rate-limited warning as admitLinkClaim(), naming the RFSS too, and the caller answers or drops.
         * @param actions Deferred actions; the warning runs with them, after every service lock is released.
         * @param link Link the message arrived on.
         * @param subFunc ROAMING sub-function of the message.
         * @param rfss RFSS identity the message names as its sender.
         * @returns bool True if the link may speak for the RFSS; otherwise, false.
         */
        bool admitRfssClaim(ActionList& actions, const P25RoamingLink& link, uint8_t subFunc, const roaming::RfssIdentity& rfss) const;
        /**
         * @brief Sets the per-link record cap (tests only; the default is ROAM_MAX_LINK_RECORDS).
         * @param cap Records one link may hold in each table.
         */
        void setLinkRecordCap(uint32_t cap);
        /**
         * @brief Records the affiliation of a unit at one of this FNE's peers to a group homed in another system. The
         *  first affiliation to the group registers it with its group home (BACA 5.5.1); a further affiliation by a new
         *  unit is a new registration trigger only while the registration is stopped awaiting one. A unit holds one
         *  affiliation per peer, so an affiliation to another group moves it. Repeating an affiliation changes nothing.
         * @param sgid Group homed in another system.
         * @param peerId Peer (site) where the unit affiliated.
         * @param unitId Unit ID or working unit ID as known at that peer.
         * @param nowMs Current time in milliseconds.
         * @returns bool True if recorded; false for an invalid SGID, a group of this system, or a disabled service.
         */
        bool groupAffiliation(const roaming::SGID& sgid, uint32_t peerId, uint32_t unitId, uint64_t nowMs);
        /**
         * @brief Removes the affiliation of a unit at one of this FNE's peers. When no affiliation (or announcement
         *  interest) remains, the group is deregistered from its group home (BACA 5.5.4).
         * @param sgid Group homed in another system.
         * @param peerId Peer (site) where the unit was affiliated.
         * @param unitId Unit ID or working unit ID as known at that peer.
         * @param nowMs Current time in milliseconds.
         * @returns bool True if the affiliation was held; otherwise, false.
         */
        bool groupDeaffiliation(const roaming::SGID& sgid, uint32_t peerId, uint32_t unitId, uint64_t nowMs);
        /**
         * @brief Gets this FNE's registration state and group service profile for a group homed in another system.
         * @param sgid Group homed in another system.
         * @param[out] record Copy of the group serving record; written only when one exists.
         * @returns bool True if this FNE holds interest in the group; otherwise, false.
         */
        bool groupRegistration(const roaming::SGID& sgid, GroupServingRecord& record) const;
        /**
         * @brief Gets a copy of the group serving table.
         * @returns std::vector<GroupServingRecord> Group serving records.
         */
        std::vector<GroupServingRecord> groupServingRecords() const;
        /**
         * @brief Gets the groups homed in another system whose Serving Registration is registered and which have an
         *  affiliated unit at one of this FNE's peers.
         * @returns std::vector<roaming::SGID> Registered groups with members (empty when none).
         */
        std::vector<roaming::SGID> registeredGroupsWithMembers() const;
        /**
         * @brief Gets a copy of the group home table.
         * @returns std::vector<GroupHomeRecord> Group home records.
         */
        std::vector<GroupHomeRecord> groupHomeRecords() const;
        /**
         * @brief Gets a copy of the group transit table.
         * @returns std::vector<GroupTransitRecord> Group transit records.
         */
        std::vector<GroupTransitRecord> groupTransitRecords() const;
        /**
         * @brief Gets the serving RFSSs registered for a group homed here and the links toward them; this is the set a
         *  group home includes in calls for the group (BACA 2.1.4.1.1, 5.5.1(2a vii)).
         * @param sgid Group homed in this system.
         * @returns std::vector<GroupHomeRecord> Registered serving RFSSs (empty when none).
         */
        std::vector<GroupHomeRecord> groupServingLinks(const roaming::SGID& sgid) const;
        /**
         * @brief Gets how many times a group Serving Registration held here, this FNE's own or one it relayed for a
         *  serving RFSS behind another link, was sent again after a link came up and accepted by the group home.
         * @param sgid Group homed in another system.
         * @param serving Serving RFSS of the registration (this FNE's own identity for its own registration).
         * @returns uint32_t Count (0 when no such registration is held).
         */
        uint32_t groupResyncs(const roaming::SGID& sgid, const roaming::RfssIdentity& serving) const;
        /**
         * @brief Deregisters a serving RFSS from a group homed here by local policy (Non-Roamed Home Deregistration;
         *  BACA 5.5.5(3)).
         * @param sgid Group homed in this system.
         * @param serving Registered serving RFSS.
         * @param nowMs Current time in milliseconds.
         * @returns bool True if sent; false if no such record exists.
         */
        bool groupHomeDeregistration(const roaming::SGID& sgid, const roaming::RfssIdentity& serving, uint64_t nowMs);
        /**
         * @brief Gets a copy of the group affiliation reports held from site hosts.
         * @returns std::vector<HostGroupReport> Host group affiliation reports.
         */
        std::vector<HostGroupReport> hostGroupReports() const;
        /**
         * @brief Gets the group affiliation report a site host holds for one unit.
         * @param peerId Host peer (site) that reported the affiliation.
         * @param suid Unit, by the registration identity this FNE knows it by.
         * @param[out] report Copy of the report; written only on success.
         * @returns bool True if the host holds a report for the unit; otherwise, false.
         */
        bool hostGroupReport(uint32_t peerId, const roaming::SUID& suid, HostGroupReport& report) const;
        /**
         * @brief Treats a group homed elsewhere as unregistered after its group home refused a call for it (VCE_SG_NOT_REG
         *  or VCE_SG_UNKNOWN; BACA 6.6.1.2.1) and sends a new Serving Registration unless one is already open.
         * @param sgid Group homed in another system.
         * @param nowMs Current time in milliseconds.
         * @returns bool True if this FNE holds interest in the group; otherwise, false.
         */
        bool groupReregister(const roaming::SGID& sgid, uint64_t nowMs);

        /**
         * @brief Sets the home state file in which the home location records and radio inhibit records of this system's
         *  units are kept across a restart (system.p25RoamingStateFile). An empty path (the default) keeps them in memory
         *  only and touches no file.
         * @param path File path.
         */
        void setStateFile(const std::string& path);
        /**
         * @brief Loads the home state file into empty tables; call once after setIdentity(), before links come up. The
         *  file is untrusted: a file that does not decode, is of another version, or names another system identity is
         *  rejected whole and nothing is restored. A record the configuration does not admit (a unit the RID ACL does not
         *  authorize, a serving RFSS in WACN BEE00 - BEEFF or of no valid identity, this system's own RFSS behind an
         *  upstream link, a registration already expired, a duplicate) is skipped and logged. The configuration wins over
         *  the file: the unit service profile is the configured one, and an expiry is never later than one registration
         *  lifetime (setIdentity() expires) from nowMs. A restored home location record is held restored: it keeps the
         *  unit's location, so a Not Confirmed registration from another serving RFSS is answered
         *  MME_MUST_CONFIRM_SU_PRESENCE (BACA 5.5.1(2b)(i)(2)), but nothing is routed or sent toward its link until the
         *  link logs in and may speak for the serving RFSS (see linkUp()); a link that logs in and may not drops it. Any
         *  accepted registration replaces it, and it expires like any other record.
         * @param nowMs Current time in milliseconds (the FNE's wall clock, the time base of every record).
         * @returns bool True if a file was read and applied; false when none is set or exists, or it was rejected.
         */
        bool loadState(uint64_t nowMs);
        /**
         * @brief Saves the home state file when its records changed since the last save, at most once per
         *  ROAM_STATE_SAVE_INTERVAL_MS (clock() calls it), or at once when forced (clean shutdown). The records are copied
         *  under the service lock and the file is written after it is released. A failed save is logged once and tried
         *  again after the interval; the previous file stays as it was.
         * @param nowMs Current time in milliseconds.
         * @param force Flag indicating the save interval is ignored (the file is still not written when nothing changed).
         * @returns bool True if the file was written; otherwise, false.
         */
        bool saveState(uint64_t nowMs, bool force = false);

    private:
        /**
         * @brief State of one link.
         * @ingroup fne_network
         */
        struct LinkState {
            P25RoamingLink link;                        //!< Link.
            bool capable = false;                       //!< P25 roaming negotiated.
            bool fne = false;                           //!< Far end is an FNE.
            uint32_t netId = 0U;                        //!< Far-end WACN ID.
            uint32_t sysId = 0U;                        //!< Far-end System ID.
            bool unitCall = false;                      //!< Unit call control negotiated.
            uint8_t version = roaming::ROAM_VERSION;    //!< ROAMING protocol version negotiated.
            bool systemWuid = false;                    //!< This FNE assigns the roaming WUIDs of the host behind the link.
            bool confirmedGroup = false;                //!< Confirmed group call procedures negotiated (with unit call
                                                        //!<  control only).
            uint8_t rfssId = 0U;                        //!< RFSS ID a host link offered at login (host links only).
            bool groupCallPermission = false;           //!< Group call permission bits of the Serving Registration
                                                        //!<  Response flags octet negotiated.
            bool wuidRanges = false;                    //!< The host behind the link takes the roaming WUID ranges of the
                                                        //!<  system (host links that negotiated roaming only).
            uint32_t wuidPoolStart = 0U;                //!< First WUID of the roaming pool the host stated at login (0 for
                                                        //!<  none; host links that negotiated roaming only).
            uint32_t wuidPoolEnd = 0U;                  //!< Last WUID of the roaming pool the host stated at login.
        };

        /**
         * @brief Open transaction, keyed by (egress link key, transaction ID).
         * @ingroup fne_network
         */
        struct Pending {
            P25RoamingLink ingress;                     //!< Link to relay the response to (invalid when originated here).
            P25RoamingLink egress;                      //!< Link the request was sent on.
            uint8_t subFunc = 0U;                       //!< Request sub-function.
            uint64_t suid = 0U;                         //!< Packed subject: the SUID, or the SGID of a group request.
            uint64_t startedMs = 0U;                    //!< Time the request was sent.
            uint64_t requestSeq = 0U;                   //!< Arrival order of the request at this FNE; for a unit Serving
                                                        //!<  Registration sent again after a link came up, the arrival order
                                                        //!<  of the served-roamer record it was sent for.
            roaming::RfssIdentity serving;              //!< Serving RFSS named by the request (forwarded Serving Registration
                                                        //!<  or group request).
            std::vector<uint8_t> bytes;                 //!< Request as sent on the egress link: retransmitted as is when
                                                        //!<  originated here, forwarded again for a retransmission when relayed.
            std::vector<uint8_t> received;              //!< Request as received on the ingress link (relayed only); a copy
                                                        //!<  that matches it is a retransmission, and the relayed answer is
                                                        //!<  kept for it.
            roaming::RetransmitTimer resend;            //!< Retransmission schedule (originated only).
            bool resync = false;                        //!< Flag indicating a registration sent again after a link came up.
            uint8_t value = 0U;                         //!< Qualifier of a Home Deregistration originated here.
            uint32_t attempt = 0U;                      //!< Attempt number of a Home Deregistration originated here (1 first;
                                                        //!<  above ROAM_HOME_DEREG_ATTEMPTS once stopped).
            uint32_t wuid = 0U;                         //!< WUID a relayed unit Serving Registration from a host link with
                                                        //!<  system WUIDs carried (the WUID the host holds or would take; 0
                                                        //!<  for none).
        };

        /** @brief Group home or transit table key: (packed SGID, packed serving RFSS identity). */
        typedef std::pair<uint64_t, uint64_t> GroupRfssKey;

        P25RoamingServiceHost* m_host;
        mutable std::mutex m_mutex;
        uint32_t m_netId;
        uint32_t m_sysId;
        uint32_t m_expires;
        std::unordered_map<uint64_t, LinkState> m_links;
        std::unordered_map<uint32_t, P25RoamingLink> m_systems;
        P25RoamingLink m_upstreamDefault;
        std::unordered_map<uint64_t, HomeRecord> m_home;
        std::unordered_map<uint64_t, ServingRecord> m_serving;
        std::map<std::pair<uint64_t, uint32_t>, Pending> m_pending;
        uint64_t m_requestSeq;
        std::mt19937 m_random;
        std::unordered_map<uint32_t, std::set<uint32_t>> m_groupSystems;
        std::set<uint32_t> m_pinnedSystems;             //!< System keys pinned to FNE links.
        /**
         * @brief System pinned to one FNE link and the systems behind it (system.p25RoamingPeerSystems).
         * @ingroup fne_network
         */
        struct LinkPin {
            uint32_t netId = 0U;                        //!< Pinned WACN ID.
            uint32_t sysId = 0U;                        //!< Pinned System ID.
            std::set<uint32_t> behind;                  //!< System keys (SUID::systemKey) of the systems behind the link.
        };
        std::unordered_map<uint64_t, LinkPin> m_linkPins;                               //!< Keyed by P25RoamingLink::key().
        std::map<GroupRfssKey, GroupHomeRecord> m_groupHome;
        std::unordered_map<uint64_t, GroupServingRecord> m_groupServing;
        std::map<GroupRfssKey, GroupTransitRecord> m_groupTransit;
        uint64_t m_lastNowMs;
        std::map<std::pair<uint32_t, uint64_t>, HostGroupReport> m_hostGroupReports;    //!< Keyed by (host peer ID, packed SUID).
        uint32_t m_nextReportMember;                    //!< Next member Unit ID assigned to a host report.
        std::unordered_map<uint64_t, uint64_t> m_groupRetryHold;                        //!< Packed SGID -> earliest retry time of a
                                                                                        //!<  group whose record ended unreachable.

        /**
         * @brief Group status last pushed to (or answered to) the site hosts with affiliations to a group.
         * @ingroup fne_network
         */
        struct GroupStatusSent {
            uint8_t status = 0U;                        //!< Group status (roaming::RoamGroupStatus::E).
            roaming::GroupServiceProfile profile;       //!< Group service profile sent with it.
        };
        std::unordered_map<uint64_t, GroupStatusSent> m_groupStatusSent;               //!< Keyed by packed SGID.

        /**
         * @brief Home-site registrations of a home unit seen while Serving Registrations of that unit are between the
         *  unlocked lookup of its home site and their locked handling.
         * @ingroup fne_network
         */
        struct LocalRegWatch {
            uint32_t refs = 0U;                         //!< Serving Registrations of the unit inside that window.
            uint64_t serial = 0U;                       //!< Home-site registrations of the unit seen since the entry was made.
        };
        std::unordered_map<uint32_t, LocalRegWatch> m_localRegWatch;                    //!< Keyed by home Unit ID.
        uint32_t m_linkRecordCap;                       //!< Records one link may hold in each table (ROAM_MAX_LINK_RECORDS).

        /**
         * @brief Home Deregistration that timed out and is attempted again after RetryTime (BACA-B-2 5.5 Gen Req 11).
         * @ingroup fne_network
         */
        struct DeregRetry {
            uint8_t subFunc = 0U;                       //!< ROAM_HOME_DEREG or ROAM_GRP_HOME_DEREG.
            P25RoamingLink link;                        //!< Link toward the serving RFSS being deregistered.
            uint64_t subject = 0U;                      //!< Packed SUID, or packed SGID of a group.
            roaming::RfssIdentity serving;              //!< Serving RFSS being deregistered (group only).
            uint8_t qualifier = 0U;                     //!< Roamed or Non-Roamed.
            uint32_t attempt = 0U;                      //!< Attempt that timed out (1 first).
            uint64_t retryAtMs = 0U;                    //!< Earliest time of the next attempt in milliseconds.
        };
        std::vector<DeregRetry> m_deregRetry;           //!< Home Deregistrations waiting for their next attempt.

        /**
         * @brief Radio inhibit condition the home records for one of its units; a unit with no record is a normal unit.
         * @ingroup fne_network
         */
        enum class InhibitState : uint8_t {
            INHIBITED,                                  //!< A Radio Inhibit was sent (TIA-102.AABD-B 13.3.1).
            UNINHIBIT_PENDING                           //!< A Radio Uninhibit was sent and is not yet acknowledged (13.4.1).
        };
        std::map<uint32_t, InhibitState> m_inhibitedUnits;  //!< Radio inhibit records of this system's units, by Unit ID
                                                            //!<  (kept in the home state file when one is set).
        std::vector<roaming::SUID> m_uninhibitRestarts; //!< Units with a pending Radio Uninhibit that made their presence
                                                        //!<  known, for takeUninhibitRestarts().

        /**
         * @brief Kind of a registration sent again after a link came up.
         * @ingroup fne_network
         */
        enum class ResyncKind : uint8_t {
            UNIT,                                       //!< A served-roamer record (unit Serving Registration).
            GROUP,                                      //!< This FNE's own group Serving Registration.
            GROUP_TRANSIT                               //!< A group Serving Registration this FNE relayed for a serving RFSS
                                                        //!<  behind another link.
        };

        /**
         * @brief One registration waiting to be sent again toward a link that came up.
         * @ingroup fne_network
         */
        struct ResyncItem {
            ResyncKind kind = ResyncKind::UNIT;         //!< Kind of registration.
            uint64_t subject = 0U;                      //!< Packed SUID (UNIT) or packed SGID (GROUP, GROUP_TRANSIT).
            uint64_t serving = 0U;                      //!< Packed serving RFSS identity (GROUP_TRANSIT only).
        };
        /** @brief Resynchronisation hold key: (ResyncKind, subject, packed serving RFSS identity). */
        typedef std::tuple<uint8_t, uint64_t, uint64_t> ResyncKey;
        std::map<uint64_t, std::pair<P25RoamingLink, std::deque<ResyncItem>>> m_resync;    //!< Work per link that came up, by link key.
        std::map<ResyncKey, uint64_t> m_resyncHold;     //!< Registration sent again -> time it may be sent again (RetryTime).

        /**
         * @brief Request being dispatched, whose answer process() keeps for a retransmission of it.
         * @ingroup fne_network
         */
        struct RxRequest {
            bool active = false;                        //!< Flag indicating a request is being dispatched.
            P25RoamingLink link;                        //!< Link it arrived on.
            uint8_t subFunc = 0U;                       //!< Request sub-function.
            uint32_t txnId = 0U;                        //!< Transaction ID.
            std::vector<uint8_t> bytes;                 //!< Request as received.
            uint64_t nowMs = 0U;                        //!< Time it was received in milliseconds.
        };
        RxRequest m_rx;                                 //!< Request being dispatched (set and cleared by process()).
        mutable roaming::P25RoamingAnswerCache m_answers;   //!< Answers kept for retransmitted requests; recorded as the
                                                        //!<  answers are queued, so const send helpers record them as well.

        /**
         * @brief Assignment of one system WUID to one roaming SU (TIA-102.AABD-B 6.2: the WUID of a foreign SU is
         *  assigned from a pool of the serving system, and must name one SU at a time across all of its sites).
         * @ingroup fne_network
         */
        struct WuidBinding {
            uint64_t suid = 0U;                         //!< Packed SUID of the roaming SU.
            P25RoamingLink link;                        //!< Host link the SU is served behind (the served-roamer record's
                                                        //!<  link when the WUID was last assigned).
            bool reserved = false;                      //!< Flag indicating the host link went down or logged in again, so
                                                        //!<  the WUID is only reserved for the SU.
            uint64_t reservedAtMs = 0U;                 //!< Time in milliseconds the reservation began (with reserved).
        };
        uint32_t m_wuidStart;                           //!< First WUID of the system WUID pool (0 for none).
        uint32_t m_wuidEnd;                             //!< Last WUID of the system WUID pool (0 for none).
        uint64_t m_wuidOrphanHoldMs;                    //!< Time in milliseconds a WUID stays reserved after its host link
                                                        //!<  went down or logged in again.
        std::map<uint32_t, WuidBinding> m_wuids;        //!< System WUID assignments, ordered by WUID.
        std::unordered_map<uint64_t, uint32_t> m_wuidBySuid;    //!< Packed SUID -> assigned system WUID.
        bool m_wuidHoldStarted;                         //!< Flag indicating m_wuidHoldStartMs holds the first time the
                                                        //!<  service saw.
        uint64_t m_wuidHoldStartMs;                     //!< First time in milliseconds the service saw (process() or
                                                        //!<  clock()); the start-up WUID hold-off runs from it.
        bool m_wuidHoldOver;                            //!< Flag indicating the start-up WUID hold-off has ended; once set
                                                        //!<  it stays set.
        std::vector<roaming::WuidRange> m_wuidRangesSent;   //!< Roaming WUID ranges last sent to the site hosts that take
                                                            //!<  them (see hostWuidRanges()).

        std::mutex m_stateFileMutex;                    //!< Serializes loads and saves of the home state file; taken before
                                                        //!<  m_mutex, never while m_mutex is held.
        std::string m_statePath;                        //!< Home state file path (empty keeps the records in memory only).
        uint64_t m_stateSerial;                         //!< Count of changes to the records kept in the home state file.
        uint64_t m_stateSavedSerial;                    //!< m_stateSerial as of the last successful save (or the load).
        uint64_t m_stateSavedMs;                        //!< Time in milliseconds of the last save attempt.
        bool m_stateSaveFailed;                         //!< Flag indicating the last save failed (logged once until one
                                                        //!<  succeeds).
        bool m_stateCapWarned;                          //!< Flag indicating a save over ROAM_STATE_MAX_RECORDS was logged.
        bool m_hasRestoredHome;                         //!< Flag indicating home location records may still be held
                                                        //!<  restored (linkUp() looks for them only while set).

        /**
         * @brief Checks a WACN ID and System ID against this system (caller holds m_mutex).
         * @param netId WACN ID.
         * @param sysId System ID.
         * @returns bool True if they name this system; otherwise, false.
         */
        bool isOwnSystem(uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Checks whether a link that is up may carry a home location record of a serving RFSS: the link may speak
         *  for the serving system (linkMaySpeakFor()) and, for a site host link, logged in as that RFSS (caller holds
         *  m_mutex).
         * @param link Link.
         * @param serving Serving RFSS.
         * @returns bool True if the link may carry the record; otherwise, false.
         */
        bool homeLinkAdmitsLocked(const P25RoamingLink& link, const roaming::RfssIdentity& serving) const;
        /**
         * @brief Settles the restored home location records naming a link that came up: each is routed over the link when
         *  it may carry it (homeLinkAdmitsLocked()), and dropped otherwise (caller holds m_mutex).
         * @param link Link that came up.
         */
        void bindRestoredHomeLocked(const P25RoamingLink& link);
        /**
         * @brief Checks whether a link's far end is an FNE (caller holds m_mutex).
         * @param link Link.
         * @returns bool True for an FNE link; otherwise, false.
         */
        bool linkIsFne(const P25RoamingLink& link) const;
        /**
         * @brief Checks whether a link negotiated roaming (caller holds m_mutex).
         * @param link Link.
         * @returns bool True if capable; otherwise, false.
         */
        bool linkCapableLocked(const P25RoamingLink& link) const;
        /**
         * @brief Checks whether a link negotiated unit call control (caller holds m_mutex).
         * @param link Link.
         * @returns bool True if negotiated; otherwise, false.
         */
        bool linkUnitCallLocked(const P25RoamingLink& link) const;
        /**
         * @brief Checks whether a link negotiated system WUIDs (caller holds m_mutex).
         * @param link Link.
         * @returns bool True if negotiated; otherwise, false.
         */
        bool linkSystemWuidLocked(const P25RoamingLink& link) const;
        /**
         * @brief Builds the roaming WUID ranges this FNE sends its site hosts (caller holds m_mutex).
         * @param[out] truncated Optional flag set when more ranges were known than ROAM_HOST_WUID_RANGES_MAX.
         * @returns std::vector<roaming::WuidRange> System WUID pool and the pools of host links up that negotiated
         *  roaming, joined and in ascending order, at most ROAM_HOST_WUID_RANGES_MAX.
         */
        std::vector<roaming::WuidRange> wuidRangesLocked(bool* truncated = nullptr) const;
        /**
         * @brief Queues ROAM_HOST_WUID_RANGES to a host link (caller holds m_mutex).
         * @param actions Action list.
         * @param state Link state of the host link; nothing is queued unless it takes the ranges.
         * @param ranges Ranges to send.
         */
        void queueWuidRangesLocked(ActionList& actions, const LinkState& state, const std::vector<roaming::WuidRange>& ranges) const;
        /**
         * @brief Sends the roaming WUID ranges to every host link that takes them when they differ from those last sent
         *  (caller holds m_mutex).
         * @param actions Action list.
         * @returns bool True if the ranges changed (and were queued); otherwise, false.
         */
        bool wuidRangesPushLocked(ActionList& actions);
        /**
         * @brief Checks whether a link negotiated the group call permission bits (caller holds m_mutex).
         * @param link Link.
         * @returns bool True if negotiated; otherwise, false.
         */
        bool linkGroupCallPermissionLocked(const P25RoamingLink& link) const;
        /**
         * @brief Assigns the system WUID of a roaming SU whose Serving Registration success is relayed toward a host
         *  link with system WUIDs (caller holds m_mutex). The SU keeps the WUID it already holds; otherwise it takes
         *  the WUID the host offered when that lies in the pool and is free, otherwise the lowest free WUID. A WUID is
         *  never assigned to a second SU, and an SU never holds two.
         * @param suid Packed SUID.
         * @param offered WUID the Serving Registration carried (0 for none).
         * @param link Host link the SU's served-roamer record is on.
         * @returns uint32_t Assigned WUID, or 0 when the pool has no free WUID or no pool is set.
         */
        uint32_t wuidAssignLocked(uint64_t suid, uint32_t offered, const P25RoamingLink& link);
        /**
         * @brief Frees the system WUID of a roaming SU (caller holds m_mutex).
         * @param suid Packed SUID.
         * @param link Only an assignment on this link is freed; an invalid link frees whatever link holds it.
         * @param reason Short reason logged with the release.
         */
        void wuidReleaseLocked(uint64_t suid, const P25RoamingLink& link, const char* reason);
        /**
         * @brief Marks the system WUIDs of the units behind a host link reserved from now (caller holds m_mutex).
         * @param link Host link that went down or logged in again.
         */
        void wuidReserveLinkLocked(const P25RoamingLink& link);
        /**
         * @brief Frees the reserved system WUIDs whose hold has passed (caller holds m_mutex).
         * @param nowMs Current time in milliseconds.
         */
        void wuidClockLocked(uint64_t nowMs);
        /**
         * @brief Tracks the start-up WUID hold-off from the times the service sees (caller holds m_mutex). The first
         *  time seen starts it; a time ROAM_WUID_STARTUP_HOLD_MS or more past the start, or a time before the start (the
         *  wall clock stepped back), ends it for good.
         * @param nowMs Current time in milliseconds.
         */
        void wuidHoldClockLocked(uint64_t nowMs);
        /**
         * @brief Checks whether the start-up WUID hold-off is in effect (caller holds m_mutex): a system WUID pool is set
         *  and the hold-off has not ended.
         * @returns bool True if no new system WUID may be assigned yet; otherwise, false.
         */
        bool wuidHoldActiveLocked() const;
        /**
         * @brief Learns the system WUID a site host reports it holds for a roaming SU, from a Not Confirmed Serving
         *  Registration (a refresh or the resynchronisation after a link came up) on a link with system WUIDs, as the
         *  request arrives and whether or not the home answers it (caller holds m_mutex). Only an SU with no WUID
         *  yet takes one here, and only the reported WUID when it lies in the pool and no SU holds or reserves it; any
         *  other case is left to the home's answer (see wuidAssignLocked). The binding is released by the usual rules:
         *  a refusal by the home, a deregistration, or the hold after the host link goes down.
         * @param ingress Host link the request arrived on.
         * @param msg ROAM_SERVING_REG.
         */
        void wuidLearnReportLocked(const P25RoamingLink& ingress, const roaming::RoamingMessage& msg);
        /**
         * @brief Chooses a new upstream default among capable upstream links (caller holds m_mutex).
         */
        void selectUpstreamDefault();
        /**
         * @brief Generates a transaction ID for a request originated here that is not already open toward the link
         *  (caller holds m_mutex).
         * @param link Destination link.
         * @returns uint32_t Transaction ID.
         */
        uint32_t nextTxnId(const P25RoamingLink& link);
        /**
         * @brief Checks whether a request from a link fits the per-link caps (caller holds m_mutex): its open forwarded
         *  transactions and, for a new Serving Registration, its served-roamer records or, for a new group Serving
         *  Registration, its group transit records.
         * @param ingress Link the request arrived on.
         * @param msg Request to be forwarded.
         * @returns bool True if there is room; otherwise, false.
         */
        bool linkHasRoom(const P25RoamingLink& ingress, const roaming::RoamingMessage& msg) const;
        /**
         * @brief Queues the rate-limited warning for a request refused at a per-link cap.
         * @param actions Action list.
         * @param ingress Link the request arrived on.
         * @param subFunc Request sub-function.
         * @param txnId Request transaction ID.
         */
        void queueCapWarning(ActionList& actions, const P25RoamingLink& ingress, uint8_t subFunc, uint32_t txnId) const;
        /**
         * @brief The one decision behind linkMaySpeakFor() (caller holds m_mutex).
         * @param link Link the message arrived on.
         * @param netId WACN ID the message names.
         * @param sysId System ID the message names.
         * @returns bool True if the link may speak for the system; otherwise, false.
         */
        bool linkMaySpeakForLocked(const P25RoamingLink& link, uint32_t netId, uint32_t sysId) const;
        /**
         * @brief admitLinkClaim() for a caller that holds m_mutex.
         * @param actions Action list.
         * @param link Link the message arrived on.
         * @param subFunc ROAMING sub-function of the message.
         * @param netId WACN ID the message names.
         * @param sysId System ID the message names.
         * @returns bool True if the link may speak for the system; otherwise, false.
         */
        bool admitLinkClaimLocked(ActionList& actions, const P25RoamingLink& link, uint8_t subFunc, uint32_t netId, uint32_t sysId) const;
        /**
         * @brief admitRfssClaim() for a caller that holds m_mutex.
         * @param actions Action list.
         * @param link Link the message arrived on.
         * @param subFunc ROAMING sub-function of the message.
         * @param rfss RFSS identity the message names as its sender.
         * @returns bool True if the link may speak for the RFSS; otherwise, false.
         */
        bool admitRfssClaimLocked(ActionList& actions, const P25RoamingLink& link, uint8_t subFunc, const roaming::RfssIdentity& rfss) const;
        /**
         * @brief Encodes a message in the link's negotiated version and queues its send (caller holds m_mutex).
         * @param actions Action list.
         * @param link Destination link.
         * @param msg Message.
         */
        void queueSend(ActionList& actions, const P25RoamingLink& link, const roaming::RoamingMessage& msg) const;
        /**
         * @brief Queues the response to a request with a result (hop count reset, transaction ID echoed).
         * @param actions Action list.
         * @param link Destination link.
         * @param request Request being answered.
         * @param result Result code.
         */
        void queueReply(ActionList& actions, const P25RoamingLink& link, const roaming::RoamingMessage& request, uint8_t result) const;
        /**
         * @brief Builds the home's success response to a Serving Registration (caller holds m_mutex). The unit service
         *  profile is carried only toward a link that negotiated unit call control.
         * @param request Serving Registration.
         * @param ingress Link the response is sent on.
         * @param profile Unit service profile of the SU.
         * @param inhibited Flag indicating the SU is radio inhibited (BACA-B-2 3.8.2.15).
         * @returns roaming::RoamingMessage Response.
         */
        roaming::RoamingMessage successResponse(const roaming::RoamingMessage& request, const P25RoamingLink& ingress,
            const roaming::UnitProfile& profile, bool inhibited) const;
        /**
         * @brief Dispatches a decoded request (caller holds m_mutex).
         * @param actions Action list.
         * @param ingress Ingress link.
         * @param msg Request.
         * @param nowMs Current time in milliseconds.
         * @param authorized Home RID ACL result (SERVING_REG for this system only).
         * @param known Flag indicating the RID ACL lists the unit, enabled or not (SERVING_REG for this system only).
         * @param localPeer Home site holding the unit (SERVING_REG for this system only).
         * @param groupHomed Group directory result (GRP_SERVING_REG for this system only).
         * @param groupProfile Group service profile of a group homed here (GRP_SERVING_REG for this system only).
         * @param unitProfile Unit service profile (SERVING_REG for this system only).
         */
        void handleRequest(ActionList& actions, const P25RoamingLink& ingress, const roaming::RoamingMessage& msg, uint64_t nowMs,
            bool authorized, bool known, uint32_t localPeer, bool groupHomed, const roaming::GroupServiceProfile& groupProfile,
            const roaming::UnitProfile& unitProfile);
        /**
         * @brief Home handling of a Serving Registration (caller holds m_mutex). A previous serving RFSS behind a
         *  different link receives a Roamed Home Deregistration from the home; one behind the same link is
         *  deregistered by the downstream FNE whose served-roamer record changes link (see handleResponse).
         * @param actions Action list.
         * @param ingress Ingress link.
         * @param msg Request.
         * @param nowMs Current time in milliseconds.
         * @param authorized Home RID ACL result.
         * @param known Flag indicating the RID ACL lists the unit, enabled or not; a listed unit that is not authorized
         *  is refused MME_SU_REG_DISALLOWED, an unlisted one MME_SU_UNKNOWN.
         * @param localPeer Home site holding the unit, or 0.
         * @param profile Unit service profile of the SU.
         */
        void handleHomeServingReg(ActionList& actions, const P25RoamingLink& ingress, const roaming::RoamingMessage& msg, uint64_t nowMs,
            bool authorized, bool known, uint32_t localPeer, const roaming::UnitProfile& profile);
        /**
         * @brief Home handling of a Serving Deregistration (caller holds m_mutex).
         * @param actions Action list.
         * @param ingress Ingress link.
         * @param msg Request.
         */
        void handleHomeServingDereg(ActionList& actions, const P25RoamingLink& ingress, const roaming::RoamingMessage& msg);
        /**
         * @brief Forwards a request toward the SU's home system (caller holds m_mutex).
         * @param actions Action list.
         * @param ingress Ingress link.
         * @param msg Request.
         * @param nowMs Current time in milliseconds.
         */
        void forwardTowardHome(ActionList& actions, const P25RoamingLink& ingress, const roaming::RoamingMessage& msg, uint64_t nowMs);
        /**
         * @brief Forwards a request toward the SU's serving host (caller holds m_mutex).
         * @param actions Action list.
         * @param ingress Ingress link.
         * @param msg Request.
         * @param nowMs Current time in milliseconds.
         */
        void forwardTowardServing(ActionList& actions, const P25RoamingLink& ingress, const roaming::RoamingMessage& msg, uint64_t nowMs);
        /**
         * @brief Forwards a request on an egress link and opens a transaction (caller holds m_mutex).
         * @param actions Action list.
         * @param ingress Ingress link.
         * @param egress Egress link.
         * @param msg Request.
         * @param nowMs Current time in milliseconds.
         */
        void forward(ActionList& actions, const P25RoamingLink& ingress, const P25RoamingLink& egress, const roaming::RoamingMessage& msg, uint64_t nowMs);
        /**
         * @brief Sends a Home Deregistration originated here and opens its transaction (caller holds m_mutex).
         * @param actions Action list.
         * @param link Destination link.
         * @param suid Home SUID.
         * @param qualifier Roamed or Non-Roamed.
         * @param nowMs Current time in milliseconds.
         * @param attempt Attempt number (1 for the first; see ROAM_HOME_DEREG_ATTEMPTS).
         */
        void sendHomeDereg(ActionList& actions, const P25RoamingLink& link, const roaming::SUID& suid, uint8_t qualifier, uint64_t nowMs,
            uint32_t attempt = 1U);
        /**
         * @brief Encodes a message in the version negotiated on a link (caller holds m_mutex).
         * @param link Destination link.
         * @param msg Message.
         * @param[out] bytes Encoded message.
         * @returns bool True if encoded; otherwise, false.
         */
        bool encodeFor(const P25RoamingLink& link, const roaming::RoamingMessage& msg, std::vector<uint8_t>& bytes) const;
        /**
         * @brief Encodes a request originated here into its transaction, starts its retransmission schedule and queues
         *  its send (caller holds m_mutex).
         * @param actions Action list.
         * @param link Destination link.
         * @param msg Request.
         * @param[in,out] pending Transaction of the request; receives the encoded request and the schedule.
         * @param nowMs Current time in milliseconds.
         */
        void queueRequest(ActionList& actions, const P25RoamingLink& link, const roaming::RoamingMessage& msg, Pending& pending, uint64_t nowMs);
        /**
         * @brief Retransmits the requests originated here whose retransmission is due; each goes out unchanged on the link
         *  it was sent on (caller holds m_mutex).
         * @param actions Action list.
         * @param nowMs Current time in milliseconds.
         */
        void retransmitClock(ActionList& actions, uint64_t nowMs);
        /**
         * @brief Schedules the next attempt of a Home Deregistration originated here that timed out or lost its link, or
         *  logs that it is given up after ROAM_HOME_DEREG_ATTEMPTS (caller holds m_mutex).
         * @param pending Transaction that ended without an answer.
         * @param nowMs Current time in milliseconds.
         */
        void scheduleDeregRetry(const Pending& pending, uint64_t nowMs);
        /**
         * @brief Sends the Home Deregistrations whose next attempt is due, unless the object registered behind the same link
         *  again (caller holds m_mutex).
         * @param actions Action list.
         * @param nowMs Current time in milliseconds.
         */
        void deregRetryClock(ActionList& actions, uint64_t nowMs);
        /**
         * @brief Stops the Home Deregistrations of an SU toward a link it has registered behind again: their open
         *  transactions stop retransmitting and no further attempt is made (caller holds m_mutex).
         * @param suid SU.
         * @param link Link the SU registered behind.
         */
        void cancelHomeDereg(const roaming::SUID& suid, const P25RoamingLink& link);
        /**
         * @brief Queues the registrations to send again toward an FNE link that came up, replacing any work still queued
         *  for it (caller holds m_mutex).
         * @param link Link that came up.
         */
        void scheduleResync(const P25RoamingLink& link);
        /**
         * @brief Sends up to ROAM_RESYNC_PER_TICK queued registrations toward links that came up (caller holds m_mutex).
         * @param actions Action list.
         * @param nowMs Current time in milliseconds.
         */
        void resyncClock(ActionList& actions, uint64_t nowMs);
        /**
         * @brief Sends one queued registration again when it is still held, still reached over the link, has no request
         *  open and was not sent again within RetryTime (caller holds m_mutex).
         * @param actions Action list.
         * @param link Link that came up.
         * @param item Queued registration.
         * @param nowMs Current time in milliseconds.
         * @returns bool True if a request was sent; otherwise, false.
         */
        bool resyncSend(ActionList& actions, const P25RoamingLink& link, const ResyncItem& item, uint64_t nowMs);
        /**
         * @brief Checks whether a Serving Registration of an SU, forwarded or originated, is open at this FNE (caller
         *  holds m_mutex).
         * @param suid Packed SUID.
         * @returns bool True if one is open; otherwise, false.
         */
        bool unitRegistrationOpen(uint64_t suid) const;
        /**
         * @brief Applies the answer to a unit Serving Registration this FNE sent again after a link came up: a home that
         *  records the SU at another serving RFSS (MME_MUST_CONFIRM_SU_PRESENCE) shows the record here is stale, and the
         *  roamer is released behind this FNE with a Roamed Home Deregistration, as a serving host releases a roamer
         *  whose own refresh draws that answer; any other answer is only logged (caller holds m_mutex).
         * @param actions Action list.
         * @param pending Completed transaction.
         * @param rsp Response.
         * @param nowMs Current time in milliseconds.
         */
        void unitResyncOutcome(ActionList& actions, const Pending& pending, const roaming::RoamingMessage& rsp, uint64_t nowMs);
        /**
         * @brief Matches and relays (or consumes) a response (caller holds m_mutex). Relaying a successful Serving
         *  Registration Response moves the served-roamer record to the relay link; when the record was on a different
         *  link of this FNE, this FNE sends the previous serving side a Roamed Home Deregistration (BACA 5.1).
         * @param actions Action list.
         * @param from Link the response arrived on.
         * @param msg Response.
         * @param nowMs Current time in milliseconds.
         */
        void handleResponse(ActionList& actions, const P25RoamingLink& from, const roaming::RoamingMessage& msg, uint64_t nowMs);
        /**
         * @brief Removes a known link's routing entries, completes its transactions as FAILED and drops its served and
         *  transit records (caller holds m_mutex).
         * @param actions Action list.
         * @param link Link.
         */
        void linkDownLocked(ActionList& actions, const P25RoamingLink& link);
        /**
         * @brief Gets the link toward another P25 system (caller holds m_mutex); see systemLink().
         * @param netId WACN ID of the system.
         * @param sysId System ID of the system.
         * @param[out] link Link toward the system; written only on success.
         * @returns bool True if a link toward the system exists; otherwise, false.
         */
        bool systemLinkLocked(uint32_t netId, uint32_t sysId, P25RoamingLink& link) const;
        /**
         * @brief Checks the configured group authorization of a serving system (caller holds m_mutex).
         * @param netId WACN ID of the serving system.
         * @param sysId System ID of the serving system.
         * @param groupId Group ID of this system.
         * @returns bool True if p25RoamingGroupSystems allows the system to register the group; otherwise, false.
         */
        bool groupSystemAllowed(uint32_t netId, uint32_t sysId, uint32_t groupId) const;
        /**
         * @brief Checks whether a group registration state awaits a new trigger before registering again.
         * @param state GroupRegState::E value.
         * @returns bool True for DISALLOWED, UNSUPPORTED and HOME_DEREGISTERED; otherwise, false.
         */
        static bool groupStopped(uint8_t state);
        /**
         * @brief Group home handling of a group Serving Registration (caller holds m_mutex; BACA 5.5.1(2)).
         * @param actions Action list.
         * @param ingress Ingress link.
         * @param msg Request.
         * @param nowMs Current time in milliseconds.
         * @param homed Flag indicating the group directory holds the group.
         * @param profile Group service profile of the group.
         */
        void handleGroupHomeReg(ActionList& actions, const P25RoamingLink& ingress, const roaming::RoamingMessage& msg, uint64_t nowMs,
            bool homed, const roaming::GroupServiceProfile& profile);
        /**
         * @brief Group home handling of a group Serving Deregistration (caller holds m_mutex; BACA 5.5.4(2)).
         * @param actions Action list.
         * @param ingress Ingress link.
         * @param msg Request.
         */
        void handleGroupHomeDereg(ActionList& actions, const P25RoamingLink& ingress, const roaming::RoamingMessage& msg);
        /**
         * @brief Serving handling of a group Home Deregistration addressed to this FNE (caller holds m_mutex; BACA 5.5.5).
         * @param actions Action list.
         * @param ingress Ingress link.
         * @param msg Request.
         * @param nowMs Current time in milliseconds.
         */
        void handleGroupServingHomeDereg(ActionList& actions, const P25RoamingLink& ingress, const roaming::RoamingMessage& msg, uint64_t nowMs);
        /**
         * @brief Serving handling of a group Home Query addressed to this FNE (caller holds m_mutex; BACA 5.5.3).
         * @param actions Action list.
         * @param ingress Ingress link.
         * @param msg Request.
         * @param nowMs Current time in milliseconds.
         */
        void handleGroupServingQuery(ActionList& actions, const P25RoamingLink& ingress, const roaming::RoamingMessage& msg, uint64_t nowMs);
        /**
         * @brief Forwards a group home's request toward the serving RFSS it names, on the link a relayed registration
         *  was learned from (caller holds m_mutex).
         * @param actions Action list.
         * @param ingress Ingress link.
         * @param msg Request.
         * @param nowMs Current time in milliseconds.
         */
        void forwardGroupTowardServing(ActionList& actions, const P25RoamingLink& ingress, const roaming::RoamingMessage& msg, uint64_t nowMs);
        /**
         * @brief Sends a group request originated here to a registered serving RFSS (the Home Deregistration) and opens
         *  its transaction (caller holds m_mutex).
         * @param actions Action list.
         * @param rec Group home record of the addressed serving RFSS.
         * @param subFunc ROAM_GRP_HOME_DEREG.
         * @param value Query type or qualifier.
         * @param nowMs Current time in milliseconds.
         * @param attempt Attempt number of a Home Deregistration (1 for the first; see ROAM_HOME_DEREG_ATTEMPTS).
         */
        void sendGroupHomeRequest(ActionList& actions, const GroupHomeRecord& rec, uint8_t subFunc, uint8_t value, uint64_t nowMs,
            uint32_t attempt = 1U);
        /**
         * @brief Sends this FNE's group Serving Registration toward the group home and opens its transaction; without a
         *  link toward the group home the attempt completes as a timeout (caller holds m_mutex).
         * @param actions Action list.
         * @param rec Group serving record.
         * @param nowMs Current time in milliseconds.
         */
        void groupSendRegistration(ActionList& actions, GroupServingRecord& rec, uint64_t nowMs);
        /**
         * @brief Sends this FNE's group Serving Deregistration and opens its transaction (caller holds m_mutex).
         * @param actions Action list.
         * @param sgid Group homed in another system.
         * @param link Link toward the group home.
         * @param nowMs Current time in milliseconds.
         */
        void groupSendDeregistration(ActionList& actions, const roaming::SGID& sgid, const P25RoamingLink& link, uint64_t nowMs);
        /**
         * @brief Completes a group Serving Registration that went unanswered: a registration still within its expires
         *  stays in force and retries its refresh after RetryTime; otherwise the group home is unreachable and the next
         *  attempt waits RetryTime (caller holds m_mutex; BACA 5.5.1(4)).
         * @param[in,out] rec Group serving record.
         * @param nowMs Current time in milliseconds.
         */
        void groupTimeout(GroupServingRecord& rec, uint64_t nowMs);
        /**
         * @brief Checks whether this FNE still has interest in a group: an affiliation, or a group with interest whose
         *  profile names it as announcement group (caller holds m_mutex).
         * @param key Packed SGID.
         * @param[in,out] visited Packed SGIDs already examined (breaks announcement cycles).
         * @returns bool True if interest remains; otherwise, false.
         */
        bool groupHasInterest(uint64_t key, std::set<uint64_t>& visited) const;
        /**
         * @brief Stops a group whose interest has ended (caller holds m_mutex).
         * @param actions Action list.
         * @param key Packed SGID.
         * @param nowMs Current time in milliseconds.
         */
        void groupCheckInterest(ActionList& actions, uint64_t key, uint64_t nowMs);
        /**
         * @brief Deregisters a group whose interest has ended, removes its record and releases its announcement group
         *  (caller holds m_mutex; BACA 5.5.4).
         * @param actions Action list.
         * @param key Packed SGID.
         * @param nowMs Current time in milliseconds.
         */
        void groupStop(ActionList& actions, uint64_t key, uint64_t nowMs);
        /**
         * @brief Takes interest in the announcement group a registered group's profile names and registers it unless
         *  already registered (caller holds m_mutex; BACA 5.5.1(3a)).
         * @param actions Action list.
         * @param ownerKey Packed SGID of the registered group.
         * @param agroup Announcement group.
         * @param nowMs Current time in milliseconds.
         * @returns uint64_t Packed SGID of the announcement group now held, or 0 when none is held (this system's own
         *  group, or the group itself).
         */
        uint64_t groupAddAnnouncement(ActionList& actions, uint64_t ownerKey, const roaming::SGID& agroup, uint64_t nowMs);
        /**
         * @brief Releases a group's interest in its announcement group (caller holds m_mutex).
         * @param actions Action list.
         * @param ownerKey Packed SGID of the group.
         * @param agroupKey Packed SGID of the announcement group.
         * @param nowMs Current time in milliseconds.
         */
        void groupReleaseAnnouncement(ActionList& actions, uint64_t ownerKey, uint64_t agroupKey, uint64_t nowMs);
        /**
         * @brief Removes every affiliation matching a peer, or one member, from the group serving table and stops groups
         *  left without interest (caller holds m_mutex).
         * @param actions Action list.
         * @param peerId Peer whose affiliations are removed, or 0 to match the member instead.
         * @param member Member to remove when peerId is 0, (peer ID << 32) | Unit ID.
         * @param exceptKey Packed SGID left untouched, or 0.
         * @param nowMs Current time in milliseconds.
         */
        void groupRemoveMembers(ActionList& actions, uint32_t peerId, uint64_t member, uint64_t exceptKey, uint64_t nowMs);
        /**
         * @brief Applies the outcome of this FNE's group Serving Registration (caller holds m_mutex; BACA 5.5.1(3), (4)).
         * @param actions Action list.
         * @param pending Completed transaction.
         * @param txnId Transaction ID.
         * @param rsp Response, or nullptr for a timeout or a dropped link.
         * @param nowMs Current time in milliseconds.
         */
        void groupRegistrationOutcome(ActionList& actions, const Pending& pending, uint32_t txnId, const roaming::RoamingMessage* rsp,
            uint64_t nowMs);
        /**
         * @brief Runs the group serving timers: refresh before expiry, lapse at expiry and retry after RetryTime (caller
         *  holds m_mutex).
         * @param actions Action list.
         * @param nowMs Current time in milliseconds.
         */
        void groupClock(ActionList& actions, uint64_t nowMs);
        /**
         * @brief Records an affiliation to a group homed in another system (caller holds m_mutex); see groupAffiliation().
         *  A group whose previous record ended unreachable inside RetryTime starts unreachable, and a Serving Registration
         *  of the group still in flight is adopted rather than sent again.
         * @param actions Action list.
         * @param sgid Group homed in another system.
         * @param peerId Peer (site) where the unit affiliated.
         * @param unitId Unit ID or member ID as known at that peer.
         * @param nowMs Current time in milliseconds.
         * @returns bool True if recorded; false for an invalid SGID, a group of this system, or a disabled service.
         */
        bool groupAffiliationLocked(ActionList& actions, const roaming::SGID& sgid, uint32_t peerId, uint32_t unitId, uint64_t nowMs);
        /**
         * @brief Removes an affiliation to a group homed in another system (caller holds m_mutex); see groupDeaffiliation().
         * @param actions Action list.
         * @param sgid Group homed in another system.
         * @param peerId Peer (site) where the unit was affiliated.
         * @param unitId Unit ID or member ID as known at that peer.
         * @param nowMs Current time in milliseconds.
         * @returns bool True if the affiliation was held; otherwise, false.
         */
        bool groupDeaffiliationLocked(ActionList& actions, const roaming::SGID& sgid, uint32_t peerId, uint32_t unitId, uint64_t nowMs);
        /**
         * @brief Handles a site host's group affiliation report or its removal (caller holds m_mutex). A report is answered
         *  with the group's current status; a removal is not answered.
         * @param actions Action list.
         * @param ingress Host link the report arrived on.
         * @param msg ROAM_HOST_GRP_AFFIL or ROAM_HOST_GRP_UNAFFIL.
         * @param nowMs Current time in milliseconds.
         */
        void handleHostGroupReport(ActionList& actions, const P25RoamingLink& ingress, const roaming::RoamingMessage& msg, uint64_t nowMs);
        /**
         * @brief Answers a site host's WUID binding query (caller holds m_mutex). Only a site host of this system whose
         *  roaming WUIDs this FNE assigns is told the SU a system WUID is assigned or reserved to, with the group homed in
         *  another system the SU is affiliated to at the site serving it; a WUID assigned to no SU, and any query from
         *  another host link, are answered MME_SU_UNKNOWN. Nothing changes.
         * @param actions Action list.
         * @param ingress Host link the query arrived on.
         * @param msg ROAM_HOST_WUID_QUERY.
         */
        void handleHostWuidQuery(ActionList& actions, const P25RoamingLink& ingress, const roaming::RoamingMessage& msg);
        /**
         * @brief Drops every group affiliation report of a host peer and its affiliations (caller holds m_mutex).
         * @param actions Action list.
         * @param peerId Host peer.
         * @param nowMs Current time in milliseconds.
         */
        void hostReportsDropPeer(ActionList& actions, uint32_t peerId, uint64_t nowMs);
        /**
         * @brief Drops host group affiliation reports that were not repeated within ROAM_HOST_GRP_EXPIRY_MS (caller holds
         *  m_mutex).
         * @param actions Action list.
         * @param nowMs Current time in milliseconds.
         */
        void hostReportsExpire(ActionList& actions, uint64_t nowMs);
        /**
         * @brief Pushes ROAM_HOST_GRP_STATUS to the host links holding affiliations to every group whose status or group
         *  service profile changed since it was last sent; REGISTERING is never pushed (caller holds m_mutex).
         * @param actions Action list.
         */
        void groupPushChanges(ActionList& actions);
        /**
         * @brief Queues a ROAM_HOST_GRP_AFFIL_RSP or ROAM_HOST_GRP_STATUS to a host link.
         * @param actions Action list.
         * @param link Host link.
         * @param subFunc ROAM_HOST_GRP_AFFIL_RSP or ROAM_HOST_GRP_STATUS.
         * @param txnId Transaction ID (the report's for a response).
         * @param sgid Group.
         * @param status Group status (roaming::RoamGroupStatus::E).
         * @param profile Group service profile (all defaults unless REGISTERED).
         */
        void queueGroupStatus(ActionList& actions, const P25RoamingLink& link, uint8_t subFunc, uint32_t txnId, const roaming::SGID& sgid,
            uint8_t status, const roaming::GroupServiceProfile& profile) const;
        /**
         * @brief Maps a group serving state to the status reported to site hosts.
         * @param state GroupRegState::E value.
         * @returns uint8_t roaming::RoamGroupStatus::E value.
         */
        static uint8_t hostGroupStatus(uint8_t state);
        /**
         * @brief Compares two group service profiles attribute by attribute.
         * @param a First profile.
         * @param b Second profile.
         * @returns bool True if equal; otherwise, false.
         */
        static bool sameGroupProfile(const roaming::GroupServiceProfile& a, const roaming::GroupServiceProfile& b);
    };

    // ---------------------------------------------------------------------------
    //  Inline Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Gets a log name for a link direction.
     * @ingroup fne_network
     * @param link Link.
     * @returns const char* "ISSI", "UPSTREAM" or "PEER".
     */
    inline const char* linkName(const P25RoamingLink& link)
    {
        return link.gateway ? "ISSI" : (link.upstream ? "UPSTREAM" : "PEER");
    }

    /**
     * @brief Runs deferred actions of a roaming service (no service lock held) and clears the list.
     * @ingroup fne_network
     * @param actions Action list.
     */
    inline void runActions(ActionList& actions)
    {
        for (auto& action : actions) {
            action();
        }

        actions.clear();
    }

    /**
     * @brief Packs an RFSS identity into a table key.
     * @ingroup fne_network
     * @param rfss RFSS identity.
     * @returns uint64_t (system key << 8) | RFSS ID.
     */
    inline uint64_t rfssKey(const roaming::RfssIdentity& rfss)
    {
        return ((uint64_t)roaming::SUID::systemKey(rfss.netId, rfss.sysId) << 8) | rfss.rfssId;
    }

    /**
     * @brief Gets this FNE's identity as the serving RFSS of groups homed elsewhere: its system with RFSS ID 0.
     * @ingroup fne_network
     * @param netId This system's WACN ID.
     * @param sysId This system's System ID.
     * @returns roaming::RfssIdentity Serving RFSS identity.
     */
    inline roaming::RfssIdentity ownRfss(uint32_t netId, uint32_t sysId)
    {
        roaming::RfssIdentity rfss;
        rfss.netId = netId;
        rfss.sysId = sysId;
        rfss.rfssId = 0U;
        return rfss;
    }

    /**
     * @brief Queues sending an encoded ROAMING message on a link once the service lock is released.
     * @ingroup fne_network
     * @param actions Action list.
     * @param host Host interface that writes the message.
     * @param link Link to send on.
     * @param subFunc ROAMING sub-function.
     * @param[in] data Encoded message; copied.
     * @param length Length of the message in bytes.
     */
    inline void queueRoamingSend(std::vector<std::function<void()>>& actions, P25RoamingServiceHost* host, const P25RoamingLink& link,
        uint8_t subFunc, const uint8_t* data, uint32_t length)
    {
        const std::vector<uint8_t> bytes(data, data + length);
        actions.push_back([host, link, subFunc, bytes]() { host->sendRoaming(link, subFunc, bytes.data(), (uint32_t)bytes.size()); });
    }
} // namespace network

#endif // __FNE_P25_ROAMING_SERVICE_H__
