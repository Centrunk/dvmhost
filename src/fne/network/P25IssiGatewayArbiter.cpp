// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "fne/network/P25IssiGatewayArbiter.h"
#include "common/lookups/PeerListLookup.h"
#include "common/Log.h"

using namespace network;
using namespace network::roaming;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes an ISSI gateway arbiter that permits no remote system and so admits no gateway. */

P25IssiGatewayArbiter::P25IssiGatewayArbiter() :
    m_mutex(),
    m_permitted(),
    m_guardTimeMs(0U),
    m_epoch(1U),
    m_gateways(),
    m_active(0U),
    m_activeConfirmed(false),
    m_forced(0U),
    m_leftGuardUntilMs(0U),
    m_loudGuardUntilMs(0U)
{
    /* stub */
}

/* Sets the remote systems a gateway may serve and the failover guard time. */

void P25IssiGatewayArbiter::configure(const std::vector<RfssIdentity>& permitted, uint64_t guardTimeMs)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_permitted = permitted;
    m_guardTimeMs = guardTimeMs;
}

/* Admits a peer that offered itself as an ISSI gateway at login, as a standby gateway. */

IssiGatewayAdmit::E P25IssiGatewayArbiter::admit(uint32_t peerId, uint8_t priority, const std::vector<RfssIdentity>& systems,
    uint8_t version, uint64_t nowMs)
{
    if (peerId == 0U)
        return IssiGatewayAdmit::NOT_GATEWAY;

    std::lock_guard<std::mutex> lock(m_mutex);

    // A new login means the link dropped and the gateway demoted itself, but its old entry may still hold the active
    // role; remove it the same way a link loss would, whether or not this login is admitted.
    removeLocked(peerId, nowMs);

    if (priority < lookups::PEER_ISSI_GATEWAY_PRIORITY_MIN || priority > lookups::PEER_ISSI_GATEWAY_PRIORITY_MAX)
        return IssiGatewayAdmit::NOT_GATEWAY;
    if (systems.empty() || systems.size() > ROAM_ISGW_MAX_SYSTEMS)
        return IssiGatewayAdmit::INVALID_SYSTEMS;

    // a gateway may claim only a system this FNE permits; the permitted list already excludes this system and
    // BEE00 - BEEFF
    for (const RfssIdentity& system : systems) {
        bool permitted = false;
        for (const RfssIdentity& allowed : m_permitted) {
            if (allowed.netId == system.netId && allowed.sysId == system.sysId) {
                permitted = true;
                break;
            }
        }

        if (!permitted)
            return IssiGatewayAdmit::SYSTEM_NOT_PERMITTED;
    }

    if (m_gateways.size() >= ROAM_ISSI_GATEWAY_SET_MAX)
        return IssiGatewayAdmit::SET_FULL;

    IssiGatewayState gateway;
    gateway.peerId = peerId;
    gateway.priority = priority;
    gateway.version = version;
    gateway.systems.reserve(systems.size());
    for (const RfssIdentity& system : systems) {
        RfssIdentity entry;
        entry.netId = system.netId;
        entry.sysId = system.sysId;
        gateway.systems.push_back(entry);
    }
    gateway.admittedMs = nowMs;
    m_gateways[peerId] = gateway;

    LogInfoEx(LOG_MASTER, "P25 ROAMING, ISSI gateway %u admitted, priority = %u, systems = %u, epoch = %u", peerId, priority,
        (uint32_t)systems.size(), m_epoch);
    return IssiGatewayAdmit::OK;
}

/* Removes a gateway whose link to this FNE closed or timed out. */

bool P25IssiGatewayArbiter::remove(uint32_t peerId, uint64_t nowMs)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return removeLocked(peerId, nowMs);
}

/* Records a ROAM_ISGW_STATUS. */

bool P25IssiGatewayArbiter::status(uint32_t peerId, bool ready, uint8_t role, uint32_t epoch, uint64_t nowMs)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_gateways.find(peerId);
    if (it == m_gateways.end())
        return false;

    IssiGatewayState& gateway = it->second;
    gateway.ready = ready;
    gateway.reported = true;
    gateway.reportedRole = role;
    gateway.reportedEpoch = epoch;

    if (peerId == m_active) {
        if (role == RoamIsgwRole::ACTIVE && epoch == m_epoch && ready) {
            if (!m_activeConfirmed) {
                m_activeConfirmed = true;
                LogInfoEx(LOG_MASTER, "P25 ROAMING, ISSI gateway %u active, priority = %u, epoch = %u", peerId,
                    gateway.priority, m_epoch);
            }
        }
        else if (!ready) {
            demoteLocked(nowMs, "not ready");
        }
        else if (role == RoamIsgwRole::STANDBY && epoch == m_epoch) {
            // The gateway received the active role and declined it, so it holds standby and is not serving. It is
            // passed over until its next status reports it ready again.
            gateway.quiet = true;
            gateway.ready = false;
            demoteLocked(nowMs, "declined the active role");
        }

        // a status of an older epoch crossed the role message; the role is repeated
        return true;
    }

    if (role == RoamIsgwRole::ACTIVE) {
        // A gateway that claims the active role it was not given may be serving; no other gateway is made active
        // until it reports standby or the guard time passes.
        if (gateway.quiet) {
            LogWarning(LOG_MASTER, "P25 ROAMING, ISSI gateway %u claims the active role, epoch = %u, current epoch = %u", peerId,
                epoch, m_epoch);
        }

        gateway.quiet = false;
        guardLocked(m_loudGuardUntilMs, nowMs);
    }
    else if (epoch == m_epoch) {
        gateway.quiet = true;
    }

    return true;
}

/* Forces a switch of the active role, as an operator requests it. */

bool P25IssiGatewayArbiter::forceSwitch(uint32_t peerId, uint64_t nowMs)
{
    std::lock_guard<std::mutex> lock(m_mutex);

    uint32_t target = peerId;
    if (target == 0U) {
        target = bestReadyLocked(m_active);
    }
    else {
        auto it = m_gateways.find(target);
        if (it == m_gateways.end() || !it->second.ready)
            return false;
    }

    if (target == 0U || target == m_active)
        return false;

    m_forced = target;
    LogInfoEx(LOG_MASTER, "P25 ROAMING, ISSI gateway switch to %u forced, epoch = %u", target, m_epoch);
    if (m_active != 0U)
        demoteLocked(nowMs, "switch forced");

    return true;
}

/* Elects an active gateway when there is none and the guard rules allow it, and collects the ROAM_ISGW_ROLE messages
   that are due. */

std::vector<IssiGatewayRoleNotice> P25IssiGatewayArbiter::clock(uint64_t nowMs)
{
    std::lock_guard<std::mutex> lock(m_mutex);

    // A gateway that left while it may have been serving cannot report standby, so only its guard time ends the wait;
    // a connected one ends it early once every gateway that was given or claimed the active role reports standby for
    // the current epoch.
    bool guarded = nowMs < m_leftGuardUntilMs || (nowMs < m_loudGuardUntilMs && !allQuietLocked());
    if (m_active == 0U && !guarded) {
        uint32_t target = 0U;
        if (m_forced != 0U) {
            auto it = m_gateways.find(m_forced);
            if (it != m_gateways.end() && it->second.ready)
                target = m_forced;
        }

        if (target == 0U)
            target = bestReadyLocked(0U);

        if (target != 0U) {
            m_forced = 0U;
            advanceEpochLocked();
            m_active = target;
            m_activeConfirmed = false;

            IssiGatewayState& gateway = m_gateways[target];
            gateway.role = RoamIsgwRole::ACTIVE;
            gateway.quiet = false;
            LogInfoEx(LOG_MASTER, "P25 ROAMING, ISSI gateway %u elected, priority = %u, epoch = %u", target, gateway.priority,
                m_epoch);
        }
    }

    std::vector<IssiGatewayRoleNotice> notices;
    for (auto& entry : m_gateways) {
        IssiGatewayState& gateway = entry.second;
        if (gateway.reported && gateway.reportedRole == gateway.role && gateway.reportedEpoch == m_epoch)
            continue;
        if (gateway.roleSent && nowMs - gateway.roleSentMs < ROAM_ISSI_GATEWAY_ROLE_RETRY_MS)
            continue;

        IssiGatewayRoleNotice notice;
        notice.peerId = gateway.peerId;
        notice.role = gateway.role;
        notice.epoch = m_epoch;
        notice.version = gateway.version;
        notices.push_back(notice);

        gateway.roleSent = true;
        gateway.roleSentMs = nowMs;
    }

    return notices;
}

/* Gets the active gateway once it has reported holding the active role for the current epoch. */

uint32_t P25IssiGatewayArbiter::activeGateway() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_activeConfirmed ? m_active : 0U;
}

/* Resolves the gateway through which a remote ISSI system is reached. */

uint32_t P25IssiGatewayArbiter::resolve(uint32_t netId, uint32_t sysId) const
{
    uint32_t peerId = 0U;
    uint32_t epoch = 0U;
    uint8_t version = 0U;
    return route(netId, sysId, peerId, epoch, version) ? peerId : 0U;
}

/* Resolves the gateway, epoch and version with which a message for a remote ISSI system is carried. */

bool P25IssiGatewayArbiter::route(uint32_t netId, uint32_t sysId, uint32_t& peerId, uint32_t& epoch, uint8_t& version) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_active == 0U || !m_activeConfirmed)
        return false;

    auto it = m_gateways.find(m_active);
    if (it == m_gateways.end())
        return false;

    for (const RfssIdentity& system : it->second.systems) {
        if (system.netId == netId && system.sysId == sysId) {
            peerId = m_active;
            epoch = m_epoch;
            version = it->second.version;
            return true;
        }
    }

    return false;
}

/* Checks whether a gateway may carry ROAMING traffic for an epoch. */

bool P25IssiGatewayArbiter::acceptsTraffic(uint32_t peerId, uint32_t epoch) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return peerId != 0U && peerId == m_active && m_activeConfirmed && epoch == m_epoch;
}

/* Checks whether a peer is an admitted gateway. */

bool P25IssiGatewayArbiter::isGateway(uint32_t peerId) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_gateways.find(peerId) != m_gateways.end();
}

/* Gets the current election epoch. */

uint32_t P25IssiGatewayArbiter::epoch() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_epoch;
}

/* Gets a snapshot of the admitted gateways. */

std::vector<IssiGatewayState> P25IssiGatewayArbiter::gateways() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<IssiGatewayState> gateways;
    gateways.reserve(m_gateways.size());
    for (const auto& entry : m_gateways)
        gateways.push_back(entry.second);

    return gateways;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Removes a gateway; the caller holds m_mutex. */

bool P25IssiGatewayArbiter::removeLocked(uint32_t peerId, uint64_t nowMs)
{
    auto it = m_gateways.find(peerId);
    if (it == m_gateways.end())
        return false;

    bool quiet = it->second.quiet;
    if (peerId == m_active) {
        demoteLocked(nowMs, "left");
        quiet = false;
    }

    m_gateways.erase(it);
    if (m_forced == peerId)
        m_forced = 0U;

    // a gateway that may still be serving can no longer report standby, so only the guard time ends the wait
    if (!quiet)
        guardLocked(m_leftGuardUntilMs, nowMs);

    LogInfoEx(LOG_MASTER, "P25 ROAMING, ISSI gateway %u removed, epoch = %u", peerId, m_epoch);
    return true;
}

/* Takes the active role from the elected gateway and advances the epoch; the caller holds m_mutex. */

void P25IssiGatewayArbiter::demoteLocked(uint64_t nowMs, const char* reason)
{
    uint32_t peerId = m_active;
    if (peerId == 0U)
        return;

    m_active = 0U;
    m_activeConfirmed = false;
    advanceEpochLocked();

    auto it = m_gateways.find(peerId);
    if (it != m_gateways.end() && !it->second.quiet)
        guardLocked(m_loudGuardUntilMs, nowMs);

    LogWarning(LOG_MASTER, "P25 ROAMING, ISSI gateway %u no longer active, %s, epoch = %u", peerId, reason, m_epoch);
}

/* Extends a guard time to at least the guard time from now; the caller holds m_mutex. */

void P25IssiGatewayArbiter::guardLocked(uint64_t& untilMs, uint64_t nowMs)
{
    uint64_t until = nowMs + m_guardTimeMs;
    if (until > untilMs)
        untilMs = until;
}

/* Advances the epoch, skipping 0, and resets every gateway's role delivery; the caller holds m_mutex. */

void P25IssiGatewayArbiter::advanceEpochLocked()
{
    ++m_epoch;
    if (m_epoch == 0U)
        m_epoch = 1U;

    for (auto& entry : m_gateways) {
        entry.second.role = RoamIsgwRole::STANDBY;
        entry.second.roleSent = false;
    }
}

/* Finds the most preferred ready gateway; the caller holds m_mutex. */

uint32_t P25IssiGatewayArbiter::bestReadyLocked(uint32_t exclude) const
{
    const IssiGatewayState* best = nullptr;
    for (const auto& entry : m_gateways) {
        const IssiGatewayState& gateway = entry.second;
        if (gateway.peerId == exclude || !gateway.ready)
            continue;

        // m_gateways is in peer ID order, so the first gateway of a priority wins a tie
        if (best == nullptr || gateway.priority < best->priority)
            best = &gateway;
    }

    return best != nullptr ? best->peerId : 0U;
}

/* Checks whether every admitted gateway is quiet; the caller holds m_mutex. */

bool P25IssiGatewayArbiter::allQuietLocked() const
{
    for (const auto& entry : m_gateways) {
        if (!entry.second.quiet)
            return false;
    }

    return true;
}
