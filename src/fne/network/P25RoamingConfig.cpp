// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "fne/network/P25RoamingConfig.h"
#include "common/network/roaming/P25RoamingCall.h"
#include "common/network/roaming/P25RoamingGroupCall.h"

using namespace network;
using namespace network::roaming;

#include <algorithm>
#include <cctype>
#include <climits>
#include <cstdlib>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the P25RoamingConfig class. */

P25RoamingConfig::P25RoamingConfig() :
    m_enforced(false),
    m_enabled(false),
    m_netId(0U),
    m_sysId(0U),
    m_expires(ROAM_DEFAULT_EXPIRES),
    m_callIdleTimeout(ROAM_CALL_IDLE_TIMEOUT_MS / 1000U),
    m_groupSystems(),
    m_unitProfile(),
    m_peerSystems(),
    m_inhibitSystems(),
    m_operatorPeers(),
    m_confirmedGroups(),
    m_wuidStart(0U),
    m_wuidEnd(0U),
    m_stateFile(),
    m_issiGatewaySystems(),
    m_issiGatewayGuardTime(ROAM_ISSI_GATEWAY_GUARD_TIME_DEFAULT)
{
    /* stub */
}

/* Loads system.systemIdentityEnforcement, system.p25NetId, system.p25SysId, system.p25RoamingExpires,
   system.p25RoamingUnitCall, system.p25RoamingUnitSecure, system.p25RoamingGroupCall,
   system.p25RoamingCallIdleTimeout, system.p25RoamingGroupSystems and
   system.p25RoamingPeerSystems; and system.p25RoamingInhibitSystems, system.p25RoamingWuidStart,
   system.p25RoamingWuidEnd, system.p25RoamingOperatorPeers, system.p25RoamingConfirmedGroups,
   system.p25RoamingStateFile, system.p25RoamingIssiGatewaySystems and system.p25RoamingIssiGatewayGuardTime. */

RoamingConfigLoad::E P25RoamingConfig::load(yaml::Node& systemConf)
{
    m_enforced = false;
    m_enabled = false;
    m_netId = 0U;
    m_sysId = 0U;
    m_groupSystems.clear();
    m_peerSystems.clear();
    m_inhibitSystems.clear();
    m_operatorPeers.clear();
    m_confirmedGroups.clear();
    m_wuidStart = 0U;
    m_wuidEnd = 0U;
    m_stateFile.clear();
    m_issiGatewaySystems.clear();
    m_issiGatewayGuardTime = ROAM_ISSI_GATEWAY_GUARD_TIME_DEFAULT;
    m_expires = systemConf["p25RoamingExpires"].as<uint32_t>(ROAM_DEFAULT_EXPIRES);

    // BACA gives no permissive default for u-ucall (3.8.2.5: absent means no unit-to-unit permission), so the home
    //  states nothing unless configured; u-sec absent means not secure capable (3.8.2.3)
    m_unitProfile = UnitProfile();
    const uint32_t unitCall = systemConf["p25RoamingUnitCall"].as<uint32_t>(RoamUnitCall::NONE);
    if (unitCall > RoamUnitCall::BOTH) {
        return RoamingConfigLoad::UNIT_CALL_INVALID;
    }

    m_unitProfile.unitCall = (uint8_t)unitCall;
    m_unitProfile.secure = systemConf["p25RoamingUnitSecure"].as<bool>(false);

    // u-gcall absent means both emergency and non-emergency group calls (BACA 3.8.2.4), so the default changes nothing
    const uint32_t groupCall = systemConf["p25RoamingGroupCall"].as<uint32_t>(RoamGroupCall::BOTH);
    if (groupCall > RoamGroupCall::BOTH) {
        return RoamingConfigLoad::GROUP_CALL_INVALID;
    }

    m_unitProfile.groupCall = (uint8_t)groupCall;

    // the idle safety net of the roles that do not decide a call's end can only be lengthened
    m_callIdleTimeout = ROAM_CALL_IDLE_TIMEOUT_MS / 1000U;
    if (!setCallIdleTimeout(systemConf["p25RoamingCallIdleTimeout"].as<uint32_t>(ROAM_CALL_IDLE_TIMEOUT_MS / 1000U))) {
        return RoamingConfigLoad::CALL_IDLE_TIMEOUT_INVALID;
    }

    const bool enforce = systemConf["systemIdentityEnforcement"].as<bool>(false);
    const std::string netText = systemConf["p25NetId"].as<std::string>("");
    const std::string sysText = systemConf["p25SysId"].as<std::string>("");

    uint32_t netId = 0U;
    uint32_t sysId = 0U;
    const bool netValid = parseHex(netText, ROAM_MAX_WACN, netId);
    const bool sysValid = parseHex(sysText, ROAM_MAX_SYSID, sysId);

    // the protected WACN range fails startup whatever else is configured, enforcement included
    if (netValid && netId >= ROAM_WACN_PROTECTED_START && netId <= ROAM_WACN_PROTECTED_END) {
        return RoamingConfigLoad::PROTECTED_WACN;
    }

    if (!enforce) {
        // an absent key or 0 (as in the example configuration) is no identity
        const bool netSet = !netText.empty() && !(netValid && netId == 0U);
        const bool sysSet = !sysText.empty() && !(sysValid && sysId == 0U);
        return (netSet || sysSet) ? RoamingConfigLoad::IDENTITY_IGNORED : RoamingConfigLoad::OK;
    }

    // enforcement requires a WACN ID; an absent or 0 System ID accepts any System ID in that WACN
    if (!netValid || netId == 0U) {
        return RoamingConfigLoad::INVALID;
    }

    if (sysText.empty()) {
        sysId = 0U;
    }
    else if (!sysValid) {
        return RoamingConfigLoad::INVALID;
    }

    m_enforced = true;
    m_netId = netId;
    m_sysId = sysId;

    // roaming needs a single home System ID
    if (sysId == 0U) {
        return RoamingConfigLoad::OK;
    }

    if (m_expires <= ROAM_MIN_EXPIRES) {
        return RoamingConfigLoad::EXPIRES_TOO_SHORT;
    }

    // a malformed entry fails startup rather than silently allowing or denying a system
    std::vector<P25RoamingGroupSystem> groupSystems;
    if (!parseGroupSystems(systemConf["p25RoamingGroupSystems"], groupSystems)) {
        return RoamingConfigLoad::INVALID_GROUP_SYSTEMS;
    }

    std::vector<P25RoamingPeerSystem> peerSystems;
    if (!parsePeerSystems(systemConf["p25RoamingPeerSystems"], peerSystems)) {
        return RoamingConfigLoad::INVALID_PEER_SYSTEMS;
    }

    // a malformed entry fails startup rather than silently accepting or refusing another system's inhibit requests
    std::vector<P25RoamingInhibitSystem> inhibitSystems;
    if (!parseInhibitSystems(systemConf["p25RoamingInhibitSystems"], inhibitSystems)) {
        return RoamingConfigLoad::INVALID_INHIBIT_SYSTEMS;
    }

    // an invalid range fails startup rather than silently leaving every site to assign WUIDs on its own
    const uint32_t wuidStart = systemConf["p25RoamingWuidStart"].as<uint32_t>(0U);
    const uint32_t wuidEnd = systemConf["p25RoamingWuidEnd"].as<uint32_t>(0U);
    if (!validWuidPool(wuidStart, wuidEnd)) {
        return RoamingConfigLoad::INVALID_WUID_POOL;
    }

    // a malformed entry fails startup rather than silently allowing or refusing a site's operator requests
    std::vector<uint32_t> operatorPeers;
    if (!parseOperatorPeers(systemConf["p25RoamingOperatorPeers"], operatorPeers)) {
        return RoamingConfigLoad::INVALID_OPERATOR_PEERS;
    }

    // a malformed entry fails startup rather than silently running a group's calls confirmed or unconfirmed
    std::vector<P25RoamingConfirmedGroup> confirmedGroups;
    if (!parseConfirmedGroups(systemConf["p25RoamingConfirmedGroups"], confirmedGroups)) {
        return RoamingConfigLoad::INVALID_CONFIRMED_GROUPS;
    }

    // a malformed entry fails startup rather than silently admitting or refusing a gateway's remote system
    std::vector<RfssIdentity> issiGatewaySystems;
    if (!parseIssiGatewaySystems(systemConf["p25RoamingIssiGatewaySystems"], peerSystems, issiGatewaySystems)) {
        return RoamingConfigLoad::INVALID_ISSI_GATEWAY_SYSTEMS;
    }

    const uint32_t guardTime = systemConf["p25RoamingIssiGatewayGuardTime"].as<uint32_t>(ROAM_ISSI_GATEWAY_GUARD_TIME_DEFAULT);
    if (!setIssiGatewayGuardTime(guardTime)) {
        return RoamingConfigLoad::ISSI_GATEWAY_GUARD_TIME_INVALID;
    }

    // an absent or empty path holds the home records in memory only, as before the key existed
    m_stateFile = systemConf["p25RoamingStateFile"].as<std::string>("");

    m_wuidStart = wuidStart;
    m_wuidEnd = wuidEnd;
    m_groupSystems = groupSystems;
    m_peerSystems = peerSystems;
    m_inhibitSystems = inhibitSystems;
    m_operatorPeers = operatorPeers;
    m_confirmedGroups = confirmedGroups;
    m_issiGatewaySystems = issiGatewaySystems;
    m_enabled = true;
    return RoamingConfigLoad::OK;
}

/* Sets the identity directly. */

bool P25RoamingConfig::set(uint32_t netId, uint32_t sysId, uint32_t expires)
{
    m_enforced = false;
    m_enabled = false;
    m_netId = 0U;
    m_sysId = 0U;
    m_expires = expires;
    m_groupSystems.clear();
    m_peerSystems.clear();
    m_inhibitSystems.clear();
    m_operatorPeers.clear();
    m_confirmedGroups.clear();
    m_stateFile.clear();
    m_issiGatewaySystems.clear();

    if (!SUID::validIdentity(netId, sysId) || expires <= ROAM_MIN_EXPIRES ||
        (netId >= ROAM_WACN_PROTECTED_START && netId <= ROAM_WACN_PROTECTED_END)) {
        return false;
    }

    m_enforced = true;
    m_netId = netId;
    m_sysId = sysId;
    m_enabled = true;
    return true;
}

/* Sets the call idle time directly. */

bool P25RoamingConfig::setCallIdleTimeout(uint32_t seconds)
{
    // Never shorter than 4 x Theartbeat at its default (BACA 7.9.10, Annex B), the time after which another RFSS may
    //  end a segment it hears nothing on, which is also longer than the default hang times the deciding roles use; the
    //  upper limit keeps the time in milliseconds within 32 bits.
    const uint32_t minimum = std::max(ROAM_CALL_IDLE_TIMEOUT_MS, ROAM_GRP_CALL_IDLE_TIMEOUT_MS) / 1000U;
    if (seconds < minimum || seconds > (UINT32_MAX / 1000U)) {
        return false;
    }

    m_callIdleTimeout = seconds;
    return true;
}

/* Sets the unit-to-unit service profile directly. */

void P25RoamingConfig::setUnitProfile(const UnitProfile& profile)
{
    if (profile.valid()) {
        m_unitProfile = profile;
    }
}

/* Sets the pinned downstream FNE peers directly. */

bool P25RoamingConfig::setPeerSystems(const std::vector<P25RoamingPeerSystem>& systems)
{
    // a system the gateways already serve cannot also be pinned to an FNE link
    if (!m_enabled || !validPeerSystems(systems) || !validIssiGatewaySystems(m_issiGatewaySystems, systems)) {
        return false;
    }

    m_peerSystems = systems;
    return true;
}

/* Sets the permitted remote ISSI systems directly. */

bool P25RoamingConfig::setIssiGatewaySystems(const std::vector<RfssIdentity>& systems)
{
    if (!m_enabled || !validIssiGatewaySystems(systems, m_peerSystems)) {
        return false;
    }

    m_issiGatewaySystems = systems;
    return true;
}

/* Checks whether this system's ISSI gateways may serve a remote system. */

bool P25RoamingConfig::issiGatewaySystemAllowed(uint32_t netId, uint32_t sysId) const
{
    for (const RfssIdentity& system : m_issiGatewaySystems) {
        if (system.netId == netId && system.sysId == sysId) {
            return true;
        }
    }

    return false;
}

/* Sets the ISSI gateway guard time directly. */

bool P25RoamingConfig::setIssiGatewayGuardTime(uint32_t seconds)
{
    if (seconds < ROAM_ISSI_GATEWAY_GUARD_TIME_MIN || seconds > ROAM_ISSI_GATEWAY_GUARD_TIME_MAX) {
        return false;
    }

    m_issiGatewayGuardTime = seconds;
    return true;
}

/* Gets the system pinned to a downstream FNE peer. */

bool P25RoamingConfig::peerPin(uint32_t peerId, uint32_t& netId, uint32_t& sysId) const
{
    for (const P25RoamingPeerSystem& pin : m_peerSystems) {
        if (!pin.upstream && pin.peerId == peerId) {
            netId = pin.netId;
            sysId = pin.sysId;
            return true;
        }
    }

    return false;
}

/* Checks whether a system is pinned to any downstream FNE peer. */

bool P25RoamingConfig::systemPinned(uint32_t netId, uint32_t sysId) const
{
    for (const P25RoamingPeerSystem& pin : m_peerSystems) {
        if (pin.netId == netId && pin.sysId == sysId) {
            return true;
        }
    }

    return false;
}

/* Sets the accepted inhibit requesting systems directly. */

bool P25RoamingConfig::setInhibitSystems(const std::vector<P25RoamingInhibitSystem>& systems)
{
    if (!m_enabled || !validInhibitSystems(systems)) {
        return false;
    }

    m_inhibitSystems = systems;
    return true;
}

/* Checks whether another system's requests to inhibit or uninhibit this system's units are accepted. */

bool P25RoamingConfig::inhibitSystemAllowed(uint32_t netId, uint32_t sysId) const
{
    // this system is never another system; an entry naming it is kept but grants nothing
    if (netId == m_netId && sysId == m_sysId) {
        return false;
    }

    for (const P25RoamingInhibitSystem& system : m_inhibitSystems) {
        if (system.netId == netId && system.sysId == sysId) {
            return true;
        }
    }

    return false;
}

/* Sets the host peers allowed to originate operator supplementary data directly. */

bool P25RoamingConfig::setOperatorPeers(const std::vector<uint32_t>& peers)
{
    if (!m_enabled || !validOperatorPeers(peers)) {
        return false;
    }

    m_operatorPeers = peers;
    return true;
}

/* Sets the confirmed groups directly. */

bool P25RoamingConfig::setConfirmedGroups(const std::vector<P25RoamingConfirmedGroup>& groups)
{
    if (!m_enabled || !validConfirmedGroups(groups)) {
        return false;
    }

    m_confirmedGroups = groups;
    return true;
}

/* Gets the confirmed call setup time this home states for one of its groups. */

uint16_t P25RoamingConfig::confirmedSetupTime(uint32_t groupId) const
{
    for (const P25RoamingConfirmedGroup& group : m_confirmedGroups) {
        if (group.talkgroup == groupId) {
            return group.setupTime;
        }
    }

    return 0U;
}

/* Evaluates the p25Roaming object of an RPTC configuration. */

RoamingLogin::E P25RoamingConfig::evaluateLogin(const json::object& peerConfig, bool neighbor, RoamingPeerConfig& peer, uint32_t peerId) const
{
    peer = RoamingPeerConfig();
    const bool offered = P25Roaming::parseConfig(peerConfig, peer);

    // an FNE that does not enforce its identity never rejects and never negotiates roaming
    if (!m_enforced) {
        return RoamingLogin::NOT_CAPABLE;
    }

    // a WACN ID in BEE00 - BEEFF is refused for a peer exactly as for this FNE's own p25NetId (see AGENTS.md); it is
    //  checked first so a downstream FNE (exempt from the mismatch check) cannot bring one in
    if (offered && peer.netId >= ROAM_WACN_PROTECTED_START && peer.netId <= ROAM_WACN_PROTECTED_END) {
        return RoamingLogin::REJECT_PROTECTED_WACN;
    }

    // a host belongs to this system; a different WACN ID or System ID would break every home decision. A System ID
    //  of 0 accepts any System ID in the WACN
    if (!neighbor && offered && (peer.netId != m_netId || (m_sysId != 0U && peer.sysId != m_sysId))) {
        return RoamingLogin::REJECT_MISMATCH;
    }

    // roaming needs a single home System ID
    if (!m_enabled) {
        return RoamingLogin::NOT_CAPABLE;
    }

    // Each SU has one Home RFSS (BACA 2.1.3.1.1), found from the WACN ID and System ID of its SUID, so exactly one FNE
    // per system holds the identity. A downstream FNE offering this system's identity would be a second home, unless
    // it offers itself as one of this system's ISSI gateways, which hold no record and speak only through this FNE.
    if (neighbor && offered && peer.netId == m_netId && peer.sysId == m_sysId) {
        if (peer.roaming && peer.isgw) {
            return RoamingLogin::ISSI_GATEWAY;
        }

        return RoamingLogin::SAME_SYSTEM_FNE;
    }

    // an identity offered for the login check only never negotiates roaming
    if (!offered || !peer.roaming) {
        return RoamingLogin::NOT_CAPABLE;
    }

    // A downstream FNE's system identity is self-declared. A pinned peer may claim only its pinned system, and a pinned
    //  system may be claimed only by a peer pinned to it; any other claim logs in without roaming.
    if (neighbor) {
        uint32_t pinNetId = 0U, pinSysId = 0U;
        if (peerPin(peerId, pinNetId, pinSysId)) {
            if (peer.netId != pinNetId || peer.sysId != pinSysId) {
                return RoamingLogin::PIN_REFUSED;
            }
        }
        else if (systemPinned(peer.netId, peer.sysId)) {
            return RoamingLogin::PIN_REFUSED;
        }
    }

    return RoamingLogin::CAPABLE;
}

/* Builds the RPTC ACK payload. */

uint32_t P25RoamingConfig::buildConfigAck(uint8_t* payload, uint32_t payloadLen, bool refused, uint8_t version, bool systemWuid,
    bool confirmedGroup, bool talkerSuid, bool groupCallPermission, bool isgw) const
{
    const bool capable = m_enabled && !refused;
    return P25Roaming::encodeConfigAck(payload, payloadLen, capable, m_netId, m_sysId, capable, version, capable && systemWuid,
        capable && confirmedGroup, capable && talkerSuid, capable && groupCallPermission, capable && isgw);
}

/* Sets the system WUID pool directly. */

bool P25RoamingConfig::setWuidPool(uint32_t start, uint32_t end)
{
    if (!validWuidPool(start, end)) {
        return false;
    }

    m_wuidStart = start;
    m_wuidEnd = end;
    return true;
}

/* Validates a system WUID pool range. */

bool P25RoamingConfig::validWuidPool(uint32_t start, uint32_t end)
{
    // both 0 is no pool; $000000 is "No one" and $FFFFFC and above are reserved addresses (TIA-102.AABD-B A.5.2.2)
    if (start == 0U && end == 0U) {
        return true;
    }

    return start > 0U && start <= end && end <= ROAM_MAX_WUID;
}

/* Decides whether this FNE assigns the roaming WUIDs of a site host that logs in. */

RoamingWuidLogin::E P25RoamingConfig::evaluateSystemWuid(const RoamingPeerConfig& peer) const
{
    if (!peer.roaming || !peer.unitCall || !peer.systemWuid) {
        return RoamingWuidLogin::NOT_OFFERED;
    }

    if (!m_enabled || m_wuidStart == 0U) {
        return RoamingWuidLogin::NO_POOL;
    }

    // every WUID assigned must lie inside the pool the host and its voice channels treat as roaming WUIDs
    if (m_wuidStart < peer.wuidStart || m_wuidEnd > peer.wuidEnd) {
        return RoamingWuidLogin::OUTSIDE_HOST_POOL;
    }

    return RoamingWuidLogin::ASSIGNED;
}

/* Parses a hexadecimal identity string. */

bool P25RoamingConfig::parseHex(const std::string& text, uint32_t max, uint32_t& value)
{
    std::string digits = text;
    if (digits.size() >= 2U && digits[0U] == '0' && (digits[1U] == 'x' || digits[1U] == 'X')) {
        digits = digits.substr(2U);
    }

    // at most 8 hexadecimal digits fit 32 bits
    if (digits.empty() || digits.size() > 8U) {
        return false;
    }

    for (char c : digits) {
        if (::isxdigit(static_cast<unsigned char>(c)) == 0) {
            return false;
        }
    }

    const uint32_t parsed = (uint32_t)::strtoul(digits.c_str(), nullptr, 16);
    if (parsed > max) {
        return false;
    }

    value = parsed;
    return true;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Parses system.p25RoamingGroupSystems. */

bool P25RoamingConfig::parseGroupSystems(yaml::Node& node, std::vector<P25RoamingGroupSystem>& systems) const
{
    std::vector<P25RoamingGroupSystem> out;

    // an absent key allows no other system to register this system's talkgroups
    if (node.isNone()) {
        systems.swap(out);
        return true;
    }

    if (!node.isSequence()) {
        return false;
    }

    for (size_t i = 0U; i < node.size(); i++) {
        yaml::Node& entry = node[i];
        if (!entry.isMap()) {
            return false;
        }

        P25RoamingGroupSystem system;
        if (!parseHex(entry["netId"].as<std::string>(""), ROAM_MAX_WACN, system.netId) ||
            !parseHex(entry["sysId"].as<std::string>(""), ROAM_MAX_SYSID, system.sysId) ||
            !SUID::validIdentity(system.netId, system.sysId)) {
            return false;
        }

        // the protected range is refused here as everywhere else (see AGENTS.md), and this system is the home itself
        if ((system.netId >= ROAM_WACN_PROTECTED_START && system.netId <= ROAM_WACN_PROTECTED_END) ||
            (system.netId == m_netId && system.sysId == m_sysId)) {
            return false;
        }

        for (const P25RoamingGroupSystem& other : out) {
            if (other.netId == system.netId && other.sysId == system.sysId) {
                return false;
            }
        }

        // an entry must name its talkgroups; there is no wildcard
        yaml::Node& talkgroups = entry["talkgroups"];
        if (!talkgroups.isSequence() || talkgroups.size() == 0U) {
            return false;
        }

        for (size_t t = 0U; t < talkgroups.size(); t++) {
            uint32_t groupId = 0U;
            if (!talkgroups[t].isScalar() || !parseGroupId(talkgroups[t].as<std::string>(""), groupId)) {
                return false;
            }

            system.talkgroups.push_back(groupId);
        }

        out.push_back(system);
    }

    systems.swap(out);
    return true;
}

/* Parses system.p25RoamingPeerSystems. */

bool P25RoamingConfig::parsePeerSystems(yaml::Node& node, std::vector<P25RoamingPeerSystem>& systems) const
{
    std::vector<P25RoamingPeerSystem> out;

    // an absent key pins no peer
    if (node.isNone()) {
        systems.swap(out);
        return true;
    }

    if (!node.isSequence()) {
        return false;
    }

    for (size_t i = 0U; i < node.size(); i++) {
        yaml::Node& entry = node[i];
        if (!entry.isMap()) {
            return false;
        }

        // at most 9 decimal digits fit 999999999, the largest peer ID
        const std::string peerText = entry["peerId"].as<std::string>("");
        if (peerText.empty() || peerText.size() > 9U) {
            return false;
        }

        for (char c : peerText) {
            if (::isdigit(static_cast<unsigned char>(c)) == 0) {
                return false;
            }
        }

        P25RoamingPeerSystem system;
        system.peerId = (uint32_t)::strtoul(peerText.c_str(), nullptr, 10);
        if (!parseHex(entry["netId"].as<std::string>(""), ROAM_MAX_WACN, system.netId) ||
            !parseHex(entry["sysId"].as<std::string>(""), ROAM_MAX_SYSID, system.sysId)) {
            return false;
        }

        // an absent flag names a downstream peer; anything but true or false is malformed rather than read as false
        yaml::Node& upstream = entry["upstream"];
        if (!upstream.isNone()) {
            const std::string text = upstream.as<std::string>("");
            if (!upstream.isScalar() || (text != "true" && text != "false")) {
                return false;
            }

            system.upstream = (text == "true");
        }

        // an absent or empty list lets the link speak only for its own system
        yaml::Node& behind = entry["behind"];
        if (!behind.isNone()) {
            if (!behind.isSequence()) {
                return false;
            }

            for (size_t b = 0U; b < behind.size(); b++) {
                yaml::Node& item = behind[b];
                RfssIdentity other;
                if (!item.isMap() || !parseHex(item["netId"].as<std::string>(""), ROAM_MAX_WACN, other.netId) ||
                    !parseHex(item["sysId"].as<std::string>(""), ROAM_MAX_SYSID, other.sysId)) {
                    return false;
                }

                system.behind.push_back(other);
            }
        }

        out.push_back(system);
    }

    if (!validPeerSystems(out)) {
        return false;
    }

    systems.swap(out);
    return true;
}

/* Validates pinned peers. */

bool P25RoamingConfig::validPeerSystems(const std::vector<P25RoamingPeerSystem>& systems) const
{
    for (size_t i = 0U; i < systems.size(); i++) {
        const P25RoamingPeerSystem& system = systems[i];
        if (system.peerId == 0U || system.peerId > 999999999U || !SUID::validIdentity(system.netId, system.sysId)) {
            return false;
        }

        // the protected range is refused here as everywhere else (see AGENTS.md); this system is never another system
        if ((system.netId >= ROAM_WACN_PROTECTED_START && system.netId <= ROAM_WACN_PROTECTED_END) ||
            (system.netId == m_netId && system.sysId == m_sysId)) {
            return false;
        }

        // a link (peer ID in one direction) is pinned to one system
        for (size_t j = 0U; j < i; j++) {
            if (systems[j].peerId == system.peerId && systems[j].upstream == system.upstream) {
                return false;
            }
        }

        // the systems behind a link follow the same rules as the pinned system; the pinned system itself may be listed
        //  (it changes nothing), and a system may sit behind several links (redundant paths)
        for (size_t b = 0U; b < system.behind.size(); b++) {
            const RfssIdentity& other = system.behind[b];
            if (!SUID::validIdentity(other.netId, other.sysId) ||
                (other.netId >= ROAM_WACN_PROTECTED_START && other.netId <= ROAM_WACN_PROTECTED_END) ||
                (other.netId == m_netId && other.sysId == m_sysId)) {
                return false;
            }

            for (size_t c = 0U; c < b; c++) {
                if (system.behind[c].netId == other.netId && system.behind[c].sysId == other.sysId) {
                    return false;
                }
            }
        }
    }

    return true;
}

/* Parses system.p25RoamingInhibitSystems. */

bool P25RoamingConfig::parseInhibitSystems(yaml::Node& node, std::vector<P25RoamingInhibitSystem>& systems) const
{
    std::vector<P25RoamingInhibitSystem> out;

    // an absent key accepts no other system's inhibit or uninhibit request
    if (node.isNone()) {
        systems.swap(out);
        return true;
    }

    if (!node.isSequence()) {
        return false;
    }

    for (size_t i = 0U; i < node.size(); i++) {
        yaml::Node& entry = node[i];
        if (!entry.isMap()) {
            return false;
        }

        P25RoamingInhibitSystem system;
        if (!parseHex(entry["netId"].as<std::string>(""), ROAM_MAX_WACN, system.netId) ||
            !parseHex(entry["sysId"].as<std::string>(""), ROAM_MAX_SYSID, system.sysId)) {
            return false;
        }

        out.push_back(system);
    }

    if (!validInhibitSystems(out)) {
        return false;
    }

    systems.swap(out);
    return true;
}

/* Validates accepted inhibit requesting systems. */

bool P25RoamingConfig::validInhibitSystems(const std::vector<P25RoamingInhibitSystem>& systems) const
{
    for (size_t i = 0U; i < systems.size(); i++) {
        const P25RoamingInhibitSystem& system = systems[i];
        if (!SUID::validIdentity(system.netId, system.sysId)) {
            return false;
        }

        // the protected range is refused here as everywhere else (see AGENTS.md)
        if (system.netId >= ROAM_WACN_PROTECTED_START && system.netId <= ROAM_WACN_PROTECTED_END) {
            return false;
        }

        // a system is listed once
        for (size_t j = 0U; j < i; j++) {
            if (systems[j].netId == system.netId && systems[j].sysId == system.sysId) {
                return false;
            }
        }
    }

    return true;
}

/* Parses system.p25RoamingIssiGatewaySystems. */

bool P25RoamingConfig::parseIssiGatewaySystems(yaml::Node& node, const std::vector<P25RoamingPeerSystem>& peerSystems,
    std::vector<RfssIdentity>& systems) const
{
    std::vector<RfssIdentity> out;

    // an absent key admits no ISSI gateway
    if (node.isNone()) {
        systems.swap(out);
        return true;
    }

    if (!node.isSequence()) {
        return false;
    }

    for (size_t i = 0U; i < node.size(); i++) {
        yaml::Node& entry = node[i];
        if (!entry.isMap()) {
            return false;
        }

        RfssIdentity system;
        if (!parseHex(entry["netId"].as<std::string>(""), ROAM_MAX_WACN, system.netId) ||
            !parseHex(entry["sysId"].as<std::string>(""), ROAM_MAX_SYSID, system.sysId)) {
            return false;
        }

        out.push_back(system);
    }

    if (!validIssiGatewaySystems(out, peerSystems)) {
        return false;
    }

    systems.swap(out);
    return true;
}

/* Validates permitted remote ISSI systems. */

bool P25RoamingConfig::validIssiGatewaySystems(const std::vector<RfssIdentity>& systems,
    const std::vector<P25RoamingPeerSystem>& peerSystems) const
{
    // a gateway lists at most this many systems at login, so a longer list could never be served whole
    if (systems.size() > ROAM_ISGW_MAX_SYSTEMS) {
        return false;
    }

    for (size_t i = 0U; i < systems.size(); i++) {
        const RfssIdentity& system = systems[i];
        if (!SUID::validIdentity(system.netId, system.sysId)) {
            return false;
        }

        // the protected range is refused here as everywhere else (see AGENTS.md)
        if (system.netId >= ROAM_WACN_PROTECTED_START && system.netId <= ROAM_WACN_PROTECTED_END) {
            return false;
        }

        // a gateway never serves this system
        if (system.netId == m_netId && system.sysId == m_sysId) {
            return false;
        }

        // a system is listed once
        for (size_t j = 0U; j < i; j++) {
            if (systems[j].netId == system.netId && systems[j].sysId == system.sysId) {
                return false;
            }
        }

        // a system is reached one way only: through the gateways or through an FNE link, never both
        for (const P25RoamingPeerSystem& pin : peerSystems) {
            if (pin.netId == system.netId && pin.sysId == system.sysId) {
                return false;
            }

            for (const RfssIdentity& behind : pin.behind) {
                if (behind.netId == system.netId && behind.sysId == system.sysId) {
                    return false;
                }
            }
        }
    }

    return true;
}

/* Parses system.p25RoamingOperatorPeers. */

bool P25RoamingConfig::parseOperatorPeers(yaml::Node& node, std::vector<uint32_t>& peers)
{
    std::vector<uint32_t> out;

    // an absent key allows no host to originate operator supplementary data
    if (node.isNone()) {
        peers.swap(out);
        return true;
    }

    if (!node.isSequence()) {
        return false;
    }

    for (size_t i = 0U; i < node.size(); i++) {
        yaml::Node& entry = node[i];
        if (!entry.isScalar()) {
            return false;
        }

        // at most 9 decimal digits fit 999999999, the largest peer ID
        const std::string text = entry.as<std::string>("");
        if (text.empty() || text.size() > 9U) {
            return false;
        }

        for (char c : text) {
            if (::isdigit(static_cast<unsigned char>(c)) == 0) {
                return false;
            }
        }

        out.push_back((uint32_t)::strtoul(text.c_str(), nullptr, 10));
    }

    if (!validOperatorPeers(out)) {
        return false;
    }

    peers.swap(out);
    return true;
}

/* Validates the host peers allowed to originate operator supplementary data. */

bool P25RoamingConfig::validOperatorPeers(const std::vector<uint32_t>& peers)
{
    for (size_t i = 0U; i < peers.size(); i++) {
        if (peers[i] == 0U || peers[i] > 999999999U) {
            return false;
        }

        // a peer is listed once
        for (size_t j = 0U; j < i; j++) {
            if (peers[j] == peers[i]) {
                return false;
            }
        }
    }

    return true;
}

/* Parses system.p25RoamingConfirmedGroups. */

bool P25RoamingConfig::parseConfirmedGroups(yaml::Node& node, std::vector<P25RoamingConfirmedGroup>& groups)
{
    std::vector<P25RoamingConfirmedGroup> out;

    // an absent key leaves every group's roaming calls unconfirmed (g-ccsetupT 0)
    if (node.isNone()) {
        groups.swap(out);
        return true;
    }

    if (!node.isSequence()) {
        return false;
    }

    for (size_t i = 0U; i < node.size(); i++) {
        yaml::Node& entry = node[i];
        if (!entry.isMap()) {
            return false;
        }

        P25RoamingConfirmedGroup group;
        if (!parseGroupId(entry["talkgroup"].as<std::string>(""), group.talkgroup)) {
            return false;
        }

        // at most 5 decimal digits fit 32767, the largest setup time
        const std::string text = entry["setupTime"].as<std::string>("");
        if (text.empty() || text.size() > 5U) {
            return false;
        }

        for (char c : text) {
            if (::isdigit(static_cast<unsigned char>(c)) == 0) {
                return false;
            }
        }

        const uint32_t setupTime = (uint32_t)::strtoul(text.c_str(), nullptr, 10);
        if (setupTime == 0U || setupTime > ROAM_GSP_MAX_TIME) {
            return false;
        }

        group.setupTime = (uint16_t)setupTime;
        out.push_back(group);
    }

    if (!validConfirmedGroups(out)) {
        return false;
    }

    groups.swap(out);
    return true;
}

/* Validates confirmed groups. */

bool P25RoamingConfig::validConfirmedGroups(const std::vector<P25RoamingConfirmedGroup>& groups)
{
    for (size_t i = 0U; i < groups.size(); i++) {
        const P25RoamingConfirmedGroup& group = groups[i];
        if (group.talkgroup == 0U || group.talkgroup > ROAM_MAX_GROUP_ID || group.setupTime == 0U ||
            group.setupTime > ROAM_GSP_MAX_TIME) {
            return false;
        }

        // a group is listed once
        for (size_t j = 0U; j < i; j++) {
            if (groups[j].talkgroup == group.talkgroup) {
                return false;
            }
        }
    }

    return true;
}

/* Parses a decimal Group ID. */

bool P25RoamingConfig::parseGroupId(const std::string& text, uint32_t& value)
{
    // at most 5 decimal digits fit 65535
    if (text.empty() || text.size() > 5U) {
        return false;
    }

    for (char c : text) {
        if (::isdigit(static_cast<unsigned char>(c)) == 0) {
            return false;
        }
    }

    const uint32_t parsed = (uint32_t)::strtoul(text.c_str(), nullptr, 10);
    if (parsed == 0U || parsed > ROAM_MAX_GROUP_ID) {
        return false;
    }

    value = parsed;
    return true;
}
