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
 * @file P25RoamingConfig.h
 * @ingroup fne_network
 * @file P25RoamingConfig.cpp
 * @ingroup fne_network
 */
#if !defined(__FNE_P25_ROAMING_CONFIG_H__)
#define __FNE_P25_ROAMING_CONFIG_H__

#include "fne/Defines.h"
#include "common/json/json.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/yaml/Yaml.h"

#include <cstdint>
#include <string>
#include <vector>

namespace network
{
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /**
     * @addtogroup fne_network
     * @{
     */

    /** @brief Default ISSI gateway failover guard time in seconds (system.p25RoamingIssiGatewayGuardTime): the time,
     *  after the active gateway's peer timeout, before a standby gateway is made active. */
    const uint32_t ROAM_ISSI_GATEWAY_GUARD_TIME_DEFAULT = 10U;
    /** @brief Shortest ISSI gateway failover guard time in seconds. */
    const uint32_t ROAM_ISSI_GATEWAY_GUARD_TIME_MIN = 1U;
    /** @brief Longest ISSI gateway failover guard time in seconds. */
    const uint32_t ROAM_ISSI_GATEWAY_GUARD_TIME_MAX = 300U;

    /** @} */

    /**
     * @brief Result of loading the FNE P25 roaming configuration.
     * @ingroup fne_network
     */
    namespace RoamingConfigLoad {
        /** @brief Load Result */
        enum E : uint8_t {
            OK = 0U,                                    //!< Loaded
            INVALID = 1U,                               //!< Enforcement on with a missing, malformed or out-of-range identity;
                                                        //!<  startup must fail
            EXPIRES_TOO_SHORT = 2U,                     //!< Enforcement on with a System ID and p25RoamingExpires <= 14400;
                                                        //!<  startup must fail
            PROTECTED_WACN = 3U,                        //!< p25NetId inside BEE00 - BEEFF; startup must fail
            IDENTITY_IGNORED = 4U,                      //!< Enforcement off with p25NetId or p25SysId set; the identity is
                                                        //!<  ignored
            INVALID_GROUP_SYSTEMS = 5U,                 //!< P25 roaming enabled with a malformed p25RoamingGroupSystems entry;
                                                        //!<  startup must fail
            UNIT_CALL_INVALID = 6U,                     //!< p25RoamingUnitCall outside 0 - 3; startup must fail
            INVALID_PEER_SYSTEMS = 7U,                  //!< P25 roaming enabled with a malformed p25RoamingPeerSystems entry;
                                                        //!<  startup must fail
            INVALID_INHIBIT_SYSTEMS = 8U,               //!< P25 roaming enabled with a malformed p25RoamingInhibitSystems
                                                        //!<  entry; startup must fail
            INVALID_WUID_POOL = 9U,                     //!< P25 roaming enabled with p25RoamingWuidStart and
                                                        //!<  p25RoamingWuidEnd not both 0 and not a valid range; startup must
                                                        //!<  fail
            INVALID_OPERATOR_PEERS = 10U,               //!< P25 roaming enabled with a malformed p25RoamingOperatorPeers
                                                        //!<  entry; startup must fail
            INVALID_CONFIRMED_GROUPS = 11U,             //!< P25 roaming enabled with a malformed p25RoamingConfirmedGroups
                                                        //!<  entry; startup must fail
            GROUP_CALL_INVALID = 12U,                   //!< p25RoamingGroupCall outside 0 - 3; startup must fail
            CALL_IDLE_TIMEOUT_INVALID = 13U,            //!< p25RoamingCallIdleTimeout below the default (40 seconds) or
                                                        //!<  above 4294967 seconds; startup must fail
            INVALID_ISSI_GATEWAY_SYSTEMS = 14U,         //!< P25 roaming enabled with a malformed
                                                        //!<  p25RoamingIssiGatewaySystems entry; startup must fail
            ISSI_GATEWAY_GUARD_TIME_INVALID = 15U       //!< P25 roaming enabled with p25RoamingIssiGatewayGuardTime outside
                                                        //!<  1 - 300 seconds; startup must fail
        };
    }

    /**
     * @brief Result of evaluating whether this FNE assigns the roaming WUIDs of a site host that logs in.
     * @ingroup fne_network
     */
    namespace RoamingWuidLogin {
        /** @brief WUID Login Result */
        enum E : uint8_t {
            NOT_OFFERED = 0U,                           //!< The host did not offer system WUIDs; it assigns from its own pool
            NO_POOL = 1U,                               //!< This FNE has no system WUID pool; the host assigns from its own pool
            OUTSIDE_HOST_POOL = 2U,                     //!< The system WUID pool does not lie inside the host's own pool; the
                                                        //!<  host assigns from its own pool
            ASSIGNED = 3U                               //!< This FNE assigns the host's roaming WUIDs from the system pool
        };
    }

    /**
     * @brief Result of evaluating a peer's P25 identity at login.
     * @ingroup fne_network
     */
    namespace RoamingLogin {
        /** @brief Login Result */
        enum E : uint8_t {
            NOT_CAPABLE = 0U,                           //!< Accept the login without P25 roaming
            CAPABLE = 1U,                               //!< Accept the login with P25 roaming
            REJECT_MISMATCH = 2U,                       //!< Reject: host WACN ID, or System ID when one is enforced, differs
                                                        //!<  from this system
            SAME_SYSTEM_FNE = 3U,                       //!< Accept without P25 roaming: a downstream FNE offered this system's
                                                        //!<  own identity (exactly one FNE per system holds it, the home)
            REJECT_PROTECTED_WACN = 4U,                 //!< Reject: the offered WACN ID lies in the protected BEE00 - BEEFF range
            PIN_REFUSED = 5U,                           //!< Accept without P25 roaming: a downstream FNE offered a system other
                                                        //!<  than the one pinned to its peer ID, or a system pinned to other
                                                        //!<  peers (p25RoamingPeerSystems)
            ISSI_GATEWAY = 6U                           //!< A downstream FNE offered this system's own identity with roaming and
                                                        //!<  an "isgw" object: an ISSI gateway of this system, admitted only
                                                        //!<  when the peer list marks it as one; otherwise SAME_SYSTEM_FNE
        };
    }

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Another P25 system this system, as group home, allows to register some of its talkgroups
     *  (system.p25RoamingGroupSystems; TIA-102.BACA-B 2.1.3.1.2).
     * @ingroup fne_network
     */
    struct HOST_SW_API P25RoamingGroupSystem {
        uint32_t netId = 0U;                            //!< WACN ID of the serving system.
        uint32_t sysId = 0U;                            //!< System ID of the serving system.
        std::vector<uint32_t> talkgroups;               //!< Group IDs of this system the serving system may register.
    };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief The one other P25 system an FNE link may claim in its login, and the systems behind it whose roaming
     *  messages the link may relay (system.p25RoamingPeerSystems).
     * @ingroup fne_network
     */
    struct HOST_SW_API P25RoamingPeerSystem {
        uint32_t peerId = 0U;                           //!< Peer ID of the downstream FNE, or this FNE's own peer ID on an
                                                        //!<  upstream master connection (peers[].peerId) when upstream is set.
        uint32_t netId = 0U;                            //!< WACN ID the peer may claim.
        uint32_t sysId = 0U;                            //!< System ID the peer may claim.
        bool upstream = false;                          //!< Flag indicating the entry names an upstream master connection.
        std::vector<roaming::RfssIdentity> behind;      //!< Other systems reachable behind the link that a roaming message
                                                        //!<  arriving on it may name as its serving or home system (RFSS
                                                        //!<  ID unused, 0); empty for a direct link.
    };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Another P25 system whose requests to inhibit or uninhibit this system's units are accepted
     *  (system.p25RoamingInhibitSystems).
     * @ingroup fne_network
     */
    struct HOST_SW_API P25RoamingInhibitSystem {
        uint32_t netId = 0U;                            //!< WACN ID of the requesting system (1 - FFFFF).
        uint32_t sysId = 0U;                            //!< System ID of the requesting system (1 - FFF).
    };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief A group of this system whose roaming group calls are confirmed, with its confirmed call setup time
     *  (system.p25RoamingConfirmedGroups; the g-ccsetupT this home states in the group's service profile).
     * @ingroup fne_network
     */
    struct HOST_SW_API P25RoamingConfirmedGroup {
        uint32_t talkgroup = 0U;                        //!< Group ID of this system (1 - 65535).
        uint16_t setupTime = 0U;                        //!< Confirmed call setup time in tenths of a second (1 - 32766), or
                                                        //!<  32767 for an infinite setup time.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Holds this FNE's P25 system identity and roaming parameters and evaluates peer logins.
     * @ingroup fne_network
     */
    class HOST_SW_API P25RoamingConfig {
    public:
        /**
         * @brief Initializes a new instance of the P25RoamingConfig class (no identity, roaming disabled).
         */
        P25RoamingConfig();

        /**
         * @brief Loads system.systemIdentityEnforcement, system.p25NetId, system.p25SysId,
         *  system.p25RoamingExpires, system.p25RoamingUnitCall, system.p25RoamingUnitSecure,
         *  system.p25RoamingGroupCall, system.p25RoamingCallIdleTimeout and, while roaming is enabled,
         *  system.p25RoamingGroupSystems and system.p25RoamingPeerSystems.
         *  While roaming is enabled it also loads system.p25RoamingInhibitSystems, system.p25RoamingWuidStart,
         *  system.p25RoamingWuidEnd, system.p25RoamingOperatorPeers, system.p25RoamingStateFile,
         *  system.p25RoamingIssiGatewaySystems and system.p25RoamingIssiGatewayGuardTime.
         * @param systemConf FNE system configuration node.
         * @returns RoamingConfigLoad::E Load result; roaming is enabled only on OK with enforcement on and a
         *  non-zero System ID.
         */
        RoamingConfigLoad::E load(yaml::Node& systemConf);
        /**
         * @brief Sets the identity directly with enforcement on and a specific System ID (used by tests and harnesses);
         *  applies the same validation as load().
         * @param netId System WACN ID.
         * @param sysId System ID.
         * @param expires Home registration lifetime in seconds.
         * @returns bool True if roaming is enabled; otherwise, false.
         */
        bool set(uint32_t netId, uint32_t sysId, uint32_t expires);

        /**
         * @brief Gets whether this FNE enforces the P25 system identity of the hosts that log in.
         * @returns bool True if enforced; otherwise, false.
         */
        bool enforced() const { return m_enforced; }
        /**
         * @brief Gets whether this FNE negotiates P25 roaming (identity enforced with a specific System ID).
         * @returns bool True if enabled; otherwise, false.
         */
        bool enabled() const { return m_enabled; }
        /**
         * @brief Gets this system's WACN ID.
         * @returns uint32_t WACN ID, or 0 when enforcement is off.
         */
        uint32_t netId() const { return m_netId; }
        /**
         * @brief Gets this system's System ID.
         * @returns uint32_t System ID; 0 when enforcement is off, or when any System ID in the WACN is accepted.
         */
        uint32_t sysId() const { return m_sysId; }
        /**
         * @brief Gets the home registration lifetime returned as expires.
         * @returns uint32_t Lifetime in seconds.
         */
        uint32_t expires() const { return m_expires; }
        /**
         * @brief Gets the time without voice or call control after which a role that does not decide a roaming call's
         *  end drops its part of the call: a serving or transit FNE of a group call, and every role of a unit-to-unit
         *  call but the called home (system.p25RoamingCallIdleTimeout). It is a safety net for a lost release, never
         *  shorter than the default, which is 4 x Theartbeat (BACA 7.9.10, Annex B).
         * @returns uint32_t Idle time in seconds.
         */
        uint32_t callIdleTimeout() const { return m_callIdleTimeout; }
        /**
         * @brief Sets the call idle time directly (used by tests and harnesses); applies the same validation as load().
         * @param seconds Idle time in seconds.
         * @returns bool True if the value was taken; otherwise, false (the previous value is kept).
         */
        bool setCallIdleTimeout(uint32_t seconds);
        /**
         * @brief Gets the other systems allowed to register this system's talkgroups (empty denies every system).
         * @returns const std::vector<P25RoamingGroupSystem>& Allowed serving systems.
         */
        const std::vector<P25RoamingGroupSystem>& groupSystems() const { return m_groupSystems; }
        /**
         * @brief Gets the FNE links pinned to the one system each may claim, with the systems behind each (empty pins
         *  none).
         * @returns const std::vector<P25RoamingPeerSystem>& Pinned peers.
         */
        const std::vector<P25RoamingPeerSystem>& peerSystems() const { return m_peerSystems; }
        /**
         * @brief Sets the pinned downstream FNE peers directly (used by tests and harnesses); applies the same
         *  validation as load().
         * @param systems Pinned peers.
         * @returns bool True if every entry is valid and roaming is enabled (the pins are taken); otherwise, false (the
         *  pins are left unchanged).
         */
        bool setPeerSystems(const std::vector<P25RoamingPeerSystem>& systems);
        /**
         * @brief Gets the remote ISSI systems this system's ISSI gateways may serve (system.p25RoamingIssiGatewaySystems;
         *  empty admits no gateway).
         * @returns const std::vector<roaming::RfssIdentity>& Permitted remote systems (RFSS ID unused, 0).
         */
        const std::vector<roaming::RfssIdentity>& issiGatewaySystems() const { return m_issiGatewaySystems; }
        /**
         * @brief Sets the permitted remote ISSI systems directly (used by tests and harnesses); applies the same
         *  validation as load().
         * @param systems Permitted remote systems.
         * @returns bool True if every entry is valid and roaming is enabled (the list is taken); otherwise, false (the
         *  list is left unchanged).
         */
        bool setIssiGatewaySystems(const std::vector<roaming::RfssIdentity>& systems);
        /**
         * @brief Checks whether this system's ISSI gateways may serve a remote system.
         * @param netId WACN ID.
         * @param sysId System ID.
         * @returns bool True if the system is listed in system.p25RoamingIssiGatewaySystems; otherwise, false.
         */
        bool issiGatewaySystemAllowed(uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Gets the time, after the active ISSI gateway's peer timeout, before a standby gateway is made active
         *  (system.p25RoamingIssiGatewayGuardTime). It lets a gateway that lost its link to this FNE stop serving before
         *  another starts.
         * @returns uint32_t Guard time in seconds.
         */
        uint32_t issiGatewayGuardTime() const { return m_issiGatewayGuardTime; }
        /**
         * @brief Sets the ISSI gateway guard time directly (used by tests and harnesses); applies the same validation as
         *  load().
         * @param seconds Guard time in seconds.
         * @returns bool True if the value was taken; otherwise, false (the previous value is kept).
         */
        bool setIssiGatewayGuardTime(uint32_t seconds);
        /**
         * @brief Gets the system pinned to a downstream FNE peer (entries naming an upstream connection are skipped).
         * @param peerId Peer ID.
         * @param[out] netId Pinned WACN ID; written only on success.
         * @param[out] sysId Pinned System ID; written only on success.
         * @returns bool True if the peer is pinned; otherwise, false.
         */
        bool peerPin(uint32_t peerId, uint32_t& netId, uint32_t& sysId) const;
        /**
         * @brief Checks whether a system is pinned to any FNE link (downstream peer or upstream connection).
         * @param netId WACN ID.
         * @param sysId System ID.
         * @returns bool True if some link is pinned to the system; otherwise, false.
         */
        bool systemPinned(uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Gets the unit service profile this home states for its units (BACA 3.8.2): u-ucall from
         *  p25RoamingUnitCall, u-sec from p25RoamingUnitSecure, u-gcall from p25RoamingGroupCall, BACA's absent
         *  values for the other attributes.
         * @returns const roaming::UnitProfile& Unit service profile.
         */
        const roaming::UnitProfile& unitProfile() const { return m_unitProfile; }
        /**
         * @brief Sets the unit-to-unit service profile directly (used by tests and harnesses).
         * @param profile Unit service profile; an out-of-range profile is ignored.
         */
        void setUnitProfile(const roaming::UnitProfile& profile);

        /**
         * @brief Gets the other systems whose requests to inhibit or uninhibit this system's units are accepted (empty
         *  accepts no other system). An entry naming this system is kept but has no effect.
         * @returns const std::vector<P25RoamingInhibitSystem>& Accepted requesting systems.
         */
        const std::vector<P25RoamingInhibitSystem>& inhibitSystems() const { return m_inhibitSystems; }
        /**
         * @brief Sets the accepted inhibit requesting systems directly (used by tests and harnesses); applies the same
         *  validation as load().
         * @param systems Accepted requesting systems.
         * @returns bool True if every entry is valid and roaming is enabled (the list is taken); otherwise, false (the
         *  list is left unchanged).
         */
        bool setInhibitSystems(const std::vector<P25RoamingInhibitSystem>& systems);
        /**
         * @brief Checks whether another system's requests to inhibit or uninhibit this system's units are accepted.
         * @param netId WACN ID of the requesting system.
         * @param sysId System ID of the requesting system.
         * @returns bool True if the system is listed and is not this system; otherwise, false.
         */
        bool inhibitSystemAllowed(uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Gets the peer IDs of this system's site hosts allowed to originate an operator's radio inhibit or
         *  uninhibit of a roaming unit through the unit's home (empty allows none).
         * @returns const std::vector<uint32_t>& Allowed host peer IDs.
         */
        const std::vector<uint32_t>& operatorPeers() const { return m_operatorPeers; }
        /**
         * @brief Sets the host peers allowed to originate operator supplementary data directly (used by tests and
         *  harnesses); applies the same validation as load().
         * @param peers Allowed host peer IDs.
         * @returns bool True if every entry is valid and roaming is enabled (the list is taken); otherwise, false (the
         *  list is left unchanged).
         */
        bool setOperatorPeers(const std::vector<uint32_t>& peers);
        /**
         * @brief Gets the groups of this system whose roaming group calls are confirmed (empty confirms none).
         * @returns const std::vector<P25RoamingConfirmedGroup>& Confirmed groups.
         */
        const std::vector<P25RoamingConfirmedGroup>& confirmedGroups() const { return m_confirmedGroups; }
        /**
         * @brief Sets the confirmed groups directly (used by tests and harnesses); applies the same validation as load().
         * @param groups Confirmed groups.
         * @returns bool True if every entry is valid and roaming is enabled (the list is taken); otherwise, false (the
         *  list is left unchanged).
         */
        bool setConfirmedGroups(const std::vector<P25RoamingConfirmedGroup>& groups);
        /**
         * @brief Gets the confirmed call setup time this home states for one of its groups (g-ccsetupT).
         * @param groupId Group ID of this system.
         * @returns uint16_t Setup time in tenths of a second (32767 infinite), or 0 for an unconfirmed group.
         */
        uint16_t confirmedSetupTime(uint32_t groupId) const;

        /**
         * @brief Gets the first WUID of the system WUID pool this FNE assigns roaming units from.
         * @returns uint32_t First WUID, or 0 when this FNE assigns no WUIDs.
         */
        uint32_t wuidStart() const { return m_wuidStart; }
        /**
         * @brief Gets the last WUID of the system WUID pool this FNE assigns roaming units from.
         * @returns uint32_t Last WUID, or 0 when this FNE assigns no WUIDs.
         */
        uint32_t wuidEnd() const { return m_wuidEnd; }
        /**
         * @brief Sets the system WUID pool directly (used by tests and harnesses); applies the same validation as load().
         * @param start First WUID (0 with end 0 removes the pool).
         * @param end Last WUID.
         * @returns bool True if the pool was taken (or removed); false if the range is invalid (the pool is left
         *  unchanged).
         */
        bool setWuidPool(uint32_t start, uint32_t end);
        /**
         * @brief Validates a system WUID pool range.
         * @param start First WUID.
         * @param end Last WUID.
         * @returns bool True if both are 0 (no pool) or 0 < start <= end <= roaming::ROAM_MAX_WUID; otherwise, false.
         */
        static bool validWuidPool(uint32_t start, uint32_t end);
        /**
         * @brief Decides whether this FNE assigns the roaming WUIDs of a site host that logs in: the host must offer
         *  system WUIDs (which it does only with unit call control) and its own roaming WUID pool must contain the
         *  whole system pool, so that every WUID assigned lies inside the pool the host and its voice channels treat
         *  as roaming WUIDs.
         * @param peer Identity and offer from the host's RPTC p25Roaming object.
         * @returns RoamingWuidLogin::E Decision.
         */
        RoamingWuidLogin::E evaluateSystemWuid(const roaming::RoamingPeerConfig& peer) const;

        /**
         * @brief Gets the path of the home state file in which the FNE keeps its home location and radio inhibit
         *  records across a restart (system.p25RoamingStateFile).
         * @returns std::string File path, or empty when the records are held in memory only.
         */
        std::string stateFile() const { return m_stateFile; }
        /**
         * @brief Sets the path of the home state file directly (used by tests and harnesses).
         * @param path File path (empty holds the records in memory only).
         */
        void setStateFile(const std::string& path) { m_stateFile = path; }

        /**
         * @brief Evaluates the p25Roaming object of an RPTC configuration.
         * @param peerConfig RPTC configuration JSON.
         * @param neighbor Flag indicating the peer is a downstream FNE (expected to be another system; one offering this
         *  system's identity is answered ISSI_GATEWAY when it offers itself as an ISSI gateway and SAME_SYSTEM_FNE
         *  otherwise, one offering a system its pin does not allow PIN_REFUSED).
         * @param[out] peer Offered identity (zeroed when none was offered).
         * @param peerId Peer ID of the login, checked against p25RoamingPeerSystems (0 checks no pin).
         * @returns RoamingLogin::E Login decision.
         */
        RoamingLogin::E evaluateLogin(const json::object& peerConfig, bool neighbor, roaming::RoamingPeerConfig& peer,
            uint32_t peerId = 0U) const;
        /**
         * @brief Builds the RPTC ACK payload (bits 6 and 5, identity and version when enabled and not refused; this build
         *  supports unit call control whenever it negotiates P25 roaming).
         * @param[out] payload Output buffer.
         * @param payloadLen Output buffer length in bytes.
         * @param refused Flag indicating the link's roaming was refused (pin or duplicate claim); the payload is then the
         *  1 byte form a peer without roaming gets.
         * @param version ROAMING protocol version negotiated for the link.
         * @param systemWuid Flag indicating this FNE assigns the host's roaming WUIDs (see evaluateSystemWuid()).
         * @param confirmedGroup Flag indicating the peer offered the confirmed group call procedures; this build runs
         *  them wherever it runs unit call control, and answers bit 3 only to a peer that offered them, so that an older
         *  peer gets the bytes it got before.
         * @param talkerSuid Flag indicating the peer offered the talker SUID field ("p25TalkerSuid": true), which this
         *  build carries whenever it answers capable; it answers bit 2 only to a peer that offered it.
         * @param groupCallPermission Flag indicating the peer offered the group call permission bits
         *  ("groupCallPermission": 1), which this build writes and reads whenever it answers capable; it answers bit 1
         *  only to a peer that offered them.
         * @param isgw Flag indicating the peer is admitted as an ISSI gateway of this system (RoamingLogin::ISSI_GATEWAY
         *  and the peer list marks it as one); the ACK then answers capable with CONFIG_ACK_ISGW.
         * @returns uint32_t Payload length (1 or roaming::CONFIG_ACK_ROAMING_LEN), or 0 on a short buffer.
         */
        uint32_t buildConfigAck(uint8_t* payload, uint32_t payloadLen, bool refused = false,
            uint8_t version = roaming::ROAM_VERSION, bool systemWuid = false, bool confirmedGroup = false,
            bool talkerSuid = false, bool groupCallPermission = false, bool isgw = false) const;

        /**
         * @brief Parses a hexadecimal identity string (optional 0x prefix, hex digits only).
         * @param text Text to parse.
         * @param max Largest accepted value.
         * @param[out] value Parsed value; written only on success.
         * @returns bool True if the text is a clean hexadecimal value of at most max; otherwise, false.
         */
        static bool parseHex(const std::string& text, uint32_t max, uint32_t& value);

    private:
        bool m_enforced;
        bool m_enabled;
        uint32_t m_netId;
        uint32_t m_sysId;
        uint32_t m_expires;
        uint32_t m_callIdleTimeout;                     //!< Call idle time of the roles that do not decide a call's end, in
                                                        //!<  seconds.
        std::vector<P25RoamingGroupSystem> m_groupSystems;
        roaming::UnitProfile m_unitProfile;
        std::vector<P25RoamingPeerSystem> m_peerSystems;   //!< Downstream FNE peers pinned to one system each.
        std::vector<P25RoamingInhibitSystem> m_inhibitSystems; //!< Systems whose inhibit and uninhibit requests are accepted.
        std::vector<uint32_t> m_operatorPeers;          //!< Host peers allowed to originate operator inhibit and uninhibit.
        std::vector<P25RoamingConfirmedGroup> m_confirmedGroups; //!< Groups whose roaming group calls are confirmed.
        uint32_t m_wuidStart;                           //!< First WUID of the system WUID pool (0 for none).
        uint32_t m_wuidEnd;                             //!< Last WUID of the system WUID pool (0 for none).
        std::string m_stateFile;                        //!< Home state file path (empty for none).
        std::vector<roaming::RfssIdentity> m_issiGatewaySystems; //!< Remote ISSI systems this system's gateways may
                                                        //!<  serve.
        uint32_t m_issiGatewayGuardTime;                //!< ISSI gateway failover guard time in seconds.

        /**
         * @brief Parses system.p25RoamingGroupSystems: a sequence of entries, each with netId and sysId (hexadecimal
         *  strings naming another system) and a non-empty talkgroups list (decimal Group IDs 1 - 65535).
         * @param node p25RoamingGroupSystems node (absent or an empty sequence allows no system).
         * @param[out] systems Parsed entries; written only on success.
         * @returns bool True if every entry is well formed; false for a malformed entry, a WACN ID in BEE00 - BEEFF, this
         *  system's own identity, or a duplicated system.
         */
        bool parseGroupSystems(yaml::Node& node, std::vector<P25RoamingGroupSystem>& systems) const;
        /**
         * @brief Parses a decimal Group ID (digits only).
         * @param text Text to parse.
         * @param[out] value Parsed value; written only on success.
         * @returns bool True if the text is 1 - 65535 in decimal; otherwise, false.
         */
        static bool parseGroupId(const std::string& text, uint32_t& value);
        /**
         * @brief Parses system.p25RoamingPeerSystems: a sequence of entries, each with peerId (decimal, 1 - 999999999)
         *  and netId and sysId (hexadecimal strings naming another system), an optional upstream flag (true or false)
         *  and an optional behind sequence of netId and sysId entries.
         * @param node p25RoamingPeerSystems node (absent or an empty sequence pins no peer).
         * @param[out] systems Parsed entries; written only on success.
         * @returns bool True if every entry is well formed; false for a malformed entry, a WACN ID in BEE00 - BEEFF, this
         *  system's own identity, a peer ID listed twice in the same direction, or a system listed twice behind one
         *  entry.
         */
        bool parsePeerSystems(yaml::Node& node, std::vector<P25RoamingPeerSystem>& systems) const;
        /**
         * @brief Validates pinned peers: each peer ID 1 - 999999999 listed once per direction, each system (pinned or
         *  behind) assigned, outside BEE00 - BEEFF and not this system, and no system listed twice behind one entry. A
         *  behind entry naming the entry's own pinned system is accepted (redundant: a link always speaks for its own
         *  system).
         * @param systems Pinned peers.
         * @returns bool True if every entry is valid; otherwise, false.
         */
        bool validPeerSystems(const std::vector<P25RoamingPeerSystem>& systems) const;
        /**
         * @brief Parses system.p25RoamingInhibitSystems: a sequence of entries, each with netId and sysId (hexadecimal
         *  strings).
         * @param node p25RoamingInhibitSystems node (absent or an empty sequence accepts no other system).
         * @param[out] systems Parsed entries; written only on success.
         * @returns bool True if every entry is well formed; false for a malformed entry, a WACN ID or System ID of 0 or
         *  out of range, a WACN ID in BEE00 - BEEFF, or a system listed twice.
         */
        bool parseInhibitSystems(yaml::Node& node, std::vector<P25RoamingInhibitSystem>& systems) const;
        /**
         * @brief Validates accepted inhibit requesting systems: each system assigned (WACN ID 1 - FFFFF, System ID 1 -
         *  FFF), outside BEE00 - BEEFF and listed once. This system's own identity is accepted and has no effect.
         * @param systems Accepted requesting systems.
         * @returns bool True if every entry is valid; otherwise, false.
         */
        bool validInhibitSystems(const std::vector<P25RoamingInhibitSystem>& systems) const;
        /**
         * @brief Parses system.p25RoamingOperatorPeers: a sequence of decimal peer IDs.
         * @param node p25RoamingOperatorPeers node (absent or an empty sequence allows no peer).
         * @param[out] peers Parsed peer IDs; written only on success.
         * @returns bool True if every entry is well formed; false for an entry that is not a decimal peer ID of 1 -
         *  999999999, or a peer ID listed twice.
         */
        static bool parseOperatorPeers(yaml::Node& node, std::vector<uint32_t>& peers);
        /**
         * @brief Validates the host peers allowed to originate operator supplementary data: each peer ID 1 - 999999999
         *  and listed once.
         * @param peers Allowed host peer IDs.
         * @returns bool True if every entry is valid; otherwise, false.
         */
        static bool validOperatorPeers(const std::vector<uint32_t>& peers);
        /**
         * @brief Parses system.p25RoamingConfirmedGroups: a sequence of entries, each with talkgroup (decimal Group ID
         *  1 - 65535) and setupTime (decimal tenths of a second, 1 - 32767; 32767 is infinite).
         * @param node p25RoamingConfirmedGroups node (absent or an empty sequence confirms no group).
         * @param[out] groups Parsed entries; written only on success.
         * @returns bool True if every entry is well formed; false for a malformed entry, a setup time outside 1 - 32767,
         *  or a group listed twice.
         */
        static bool parseConfirmedGroups(yaml::Node& node, std::vector<P25RoamingConfirmedGroup>& groups);
        /**
         * @brief Validates confirmed groups: each Group ID 1 - 65535 listed once, each setup time 1 - 32767.
         * @param groups Confirmed groups.
         * @returns bool True if every entry is valid; otherwise, false.
         */
        static bool validConfirmedGroups(const std::vector<P25RoamingConfirmedGroup>& groups);
        /**
         * @brief Parses system.p25RoamingIssiGatewaySystems: a sequence of entries, each with netId and sysId
         *  (hexadecimal strings naming another system).
         * @param node p25RoamingIssiGatewaySystems node (absent or an empty sequence admits no gateway).
         * @param peerSystems Pinned FNE links already parsed, whose systems the gateways may not also serve.
         * @param[out] systems Parsed entries; written only on success.
         * @returns bool True if every entry is well formed and valid (see validIssiGatewaySystems()); otherwise, false.
         */
        bool parseIssiGatewaySystems(yaml::Node& node, const std::vector<P25RoamingPeerSystem>& peerSystems,
            std::vector<roaming::RfssIdentity>& systems) const;
        /**
         * @brief Validates permitted remote ISSI systems: at most roaming::ROAM_ISGW_MAX_SYSTEMS, each assigned (WACN ID
         *  1 - FFFFF, System ID 1 - FFF), outside BEE00 - BEEFF, not this system, listed once, and neither pinned to nor
         *  listed behind an FNE link in p25RoamingPeerSystems (a system is reached one way only).
         * @param systems Permitted remote systems.
         * @param peerSystems Pinned FNE links.
         * @returns bool True if every entry is valid; otherwise, false.
         */
        bool validIssiGatewaySystems(const std::vector<roaming::RfssIdentity>& systems,
            const std::vector<P25RoamingPeerSystem>& peerSystems) const;
    };
} // namespace network

#endif // __FNE_P25_ROAMING_CONFIG_H__
