// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "fne/network/issi/GatewayConfig.h"
#include "fne/network/P25RoamingConfig.h"

using namespace network;
using namespace network::issi;
using namespace network::roaming;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a disabled ISSI gateway configuration. */

GatewayConfig::GatewayConfig() :
    m_enabled(false),
    m_homePeerId(0U),
    m_systems()
{
    /* stub */
}

/* Loads the issi section. */

GatewayConfigLoad::E GatewayConfig::load(yaml::Node& issiConf, const P25RoamingConfig& roamingConfig)
{
    reset();

    // an absent section is no gateway, as before the section existed
    if (issiConf.isNone() || !issiConf["enable"].as<bool>(false)) {
        return GatewayConfigLoad::OK;
    }

    // a malformed entry fails startup rather than silently offering fewer systems than configured
    std::vector<RfssIdentity> systems;
    if (!parseSystems(issiConf["systems"], systems)) {
        return GatewayConfigLoad::INVALID_SYSTEMS;
    }

    return set(issiConf["homePeerId"].as<uint32_t>(0U), systems, roamingConfig);
}

/* Sets the configuration directly. */

GatewayConfigLoad::E GatewayConfig::set(uint32_t homePeerId, const std::vector<RfssIdentity>& systems,
    const P25RoamingConfig& roamingConfig)
{
    reset();

    // The gateway offers this FNE's system identity, and the home FNE admits a gateway only of its own system. That
    //  identity is a single WACN ID and System ID only when P25 roaming is enabled.
    if (!roamingConfig.enabled()) {
        return GatewayConfigLoad::ROAMING_REQUIRED;
    }

    if (homePeerId == 0U || homePeerId > GATEWAY_HOME_PEER_ID_MAX) {
        return GatewayConfigLoad::INVALID_HOME_PEER;
    }

    if (!validSystems(systems, roamingConfig.netId(), roamingConfig.sysId())) {
        return GatewayConfigLoad::INVALID_SYSTEMS;
    }

    m_homePeerId = homePeerId;
    m_systems = systems;
    m_enabled = true;
    return GatewayConfigLoad::OK;
}

/* Checks whether this gateway serves a remote ISSI system. */

bool GatewayConfig::serves(uint32_t netId, uint32_t sysId) const
{
    if (!m_enabled)
        return false;

    for (const RfssIdentity& system : m_systems) {
        if (system.netId == netId && system.sysId == sysId)
            return true;
    }

    return false;
}

/* Validates the remote ISSI systems of a gateway. */

bool GatewayConfig::validSystems(const std::vector<RfssIdentity>& systems, uint32_t netId, uint32_t sysId)
{
    // the home FNE admits a gateway that offers 1 - ROAM_ISGW_MAX_SYSTEMS systems
    if (systems.empty() || systems.size() > ROAM_ISGW_MAX_SYSTEMS) {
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

        // a gateway never serves its own system
        if (system.netId == netId && system.sysId == sysId) {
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

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Parses issi.systems. */

bool GatewayConfig::parseSystems(yaml::Node& node, std::vector<RfssIdentity>& systems)
{
    if (!node.isSequence()) {
        return false;
    }

    std::vector<RfssIdentity> out;
    for (size_t i = 0U; i < node.size(); i++) {
        yaml::Node& entry = node[i];
        if (!entry.isMap()) {
            return false;
        }

        RfssIdentity system;
        if (!P25RoamingConfig::parseHex(entry["netId"].as<std::string>(""), ROAM_MAX_WACN, system.netId) ||
            !P25RoamingConfig::parseHex(entry["sysId"].as<std::string>(""), ROAM_MAX_SYSID, system.sysId)) {
            return false;
        }

        out.push_back(system);
    }

    systems.swap(out);
    return true;
}

/* Clears the configuration to a disabled gateway. */

void GatewayConfig::reset()
{
    m_enabled = false;
    m_homePeerId = 0U;
    m_systems.clear();
}
