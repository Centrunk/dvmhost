// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "fne/network/RoamingConfig.h"

using namespace network;
using namespace network::roaming;

#include <cctype>
#include <cstdlib>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the RoamingConfig class. */

RoamingConfig::RoamingConfig() :
    m_enforced(false),
    m_enabled(false),
    m_netId(0U),
    m_sysId(0U),
    m_expires(ROAM_DEFAULT_EXPIRES)
{
    /* stub */
}

/* Loads system.systemIdentityEnforcement, system.p25NetId, system.p25SysId and system.p25RoamingExpires. */

RoamingConfigLoad::E RoamingConfig::load(yaml::Node& systemConf)
{
    m_enforced = false;
    m_enabled = false;
    m_netId = 0U;
    m_sysId = 0U;
    m_expires = systemConf["p25RoamingExpires"].as<uint32_t>(ROAM_DEFAULT_EXPIRES);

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

    m_enabled = true;
    return RoamingConfigLoad::OK;
}

/* Sets the identity directly. */

bool RoamingConfig::set(uint32_t netId, uint32_t sysId, uint32_t expires)
{
    m_enforced = false;
    m_enabled = false;
    m_netId = 0U;
    m_sysId = 0U;
    m_expires = expires;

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

/* Evaluates the p25Roaming object of an RPTC configuration. */

RoamingLogin::E RoamingConfig::evaluateLogin(const json::object& peerConfig, bool neighbor, RoamingPeerConfig& peer) const
{
    peer = RoamingPeerConfig();
    const bool offered = Roaming::parseConfig(peerConfig, peer);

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
    // per system holds the identity. A downstream FNE offering this system's identity would be a second home.
    if (neighbor && offered && peer.netId == m_netId && peer.sysId == m_sysId) {
        return RoamingLogin::SAME_SYSTEM_FNE;
    }

    // an identity offered for the login check only never negotiates roaming
    return (offered && peer.roaming) ? RoamingLogin::CAPABLE : RoamingLogin::NOT_CAPABLE;
}

/* Builds the RPTC ACK payload. */

uint32_t RoamingConfig::buildConfigAck(uint8_t* payload, uint32_t payloadLen) const
{
    return Roaming::encodeConfigAck(payload, payloadLen, m_enabled, m_netId, m_sysId);
}

/* Parses a hexadecimal identity string. */

bool RoamingConfig::parseHex(const std::string& text, uint32_t max, uint32_t& value)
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
