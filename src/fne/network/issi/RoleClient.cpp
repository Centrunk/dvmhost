// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "fne/network/issi/RoleClient.h"
#include "common/Log.h"

using namespace network;
using namespace network::issi;
using namespace network::roaming;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a role client with no home link, not ready and standby. */

RoleClient::RoleClient() :
    m_mutex(),
    m_linked(false),
    m_loginCount(0U),
    m_version(0U),
    m_ready(false),
    m_role(RoamIsgwRole::STANDBY),
    m_epoch(0U)
{
    /* stub */
}

/* Sets whether the gateway is ready to serve. */

bool RoleClient::setReady(bool ready, RoleStatusNotice& notice)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_ready == ready)
        return false;

    m_ready = ready;

    // a gateway that is no longer ready stops serving at once; the home elects another when it reads the status
    if (!ready && m_role == RoamIsgwRole::ACTIVE) {
        m_role = RoamIsgwRole::STANDBY;
        LogWarning(LOG_PEER, "P25 ROAMING, ISSI gateway no longer active, not ready, epoch = %u", m_epoch);
    }

    if (!m_linked)
        return false;

    noticeLocked(notice);
    return true;
}

/* Follows the home link. */

bool RoleClient::sync(bool up, uint32_t loginCount, bool admitted, uint8_t version, RoleStatusNotice& notice)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!up) {
        if (m_linked && m_role == RoamIsgwRole::ACTIVE) {
            LogWarning(LOG_PEER, "P25 ROAMING, ISSI gateway no longer active, home link lost, epoch = %u", m_epoch);
        }

        // the next time the link is up is a new login, whatever its count
        m_linked = false;
        m_loginCount = 0U;
        m_role = RoamIsgwRole::STANDBY;
        return false;
    }

    if (loginCount == m_loginCount)
        return false;

    if (m_linked && m_role == RoamIsgwRole::ACTIVE) {
        LogWarning(LOG_PEER, "P25 ROAMING, ISSI gateway no longer active, home link logged in again, epoch = %u", m_epoch);
    }

    m_loginCount = loginCount;
    m_linked = admitted;
    m_version = version;
    m_role = RoamIsgwRole::STANDBY;
    m_epoch = 0U;
    if (!admitted)
        return false;

    noticeLocked(notice);
    return true;
}

/* Records a ROAM_ISGW_ROLE from the home. */

bool RoleClient::role(uint8_t role, uint32_t epoch, RoleStatusNotice& notice)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_linked || epoch == 0U || role > RoamIsgwRole::ACTIVE)
        return false;

    // A role of an older epoch crossed a newer one on the way; the status of the role held answers it, and the home
    //  repeats whichever role is current.
    if (m_epoch != 0U && olderEpoch(epoch, m_epoch)) {
        noticeLocked(notice);
        return true;
    }

    const uint8_t was = m_role;
    m_epoch = epoch;
    m_role = (role == RoamIsgwRole::ACTIVE && m_ready) ? RoamIsgwRole::ACTIVE : RoamIsgwRole::STANDBY;

    if (m_role == RoamIsgwRole::ACTIVE && was != RoamIsgwRole::ACTIVE) {
        LogInfoEx(LOG_PEER, "P25 ROAMING, ISSI gateway active, epoch = %u", m_epoch);
    }
    else if (m_role != RoamIsgwRole::ACTIVE && was == RoamIsgwRole::ACTIVE) {
        LogWarning(LOG_PEER, "P25 ROAMING, ISSI gateway no longer active, home gave standby, epoch = %u", m_epoch);
    }
    else if (role == RoamIsgwRole::ACTIVE && m_role != RoamIsgwRole::ACTIVE) {
        LogWarning(LOG_PEER, "P25 ROAMING, ISSI gateway declined the active role, not ready, epoch = %u", m_epoch);
    }

    noticeLocked(notice);
    return true;
}

/* Gets whether the gateway may send and answer ISSI traffic. */

bool RoleClient::active() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_linked && m_ready && m_role == RoamIsgwRole::ACTIVE;
}

/* Fences ISSI traffic to an election epoch. */

bool RoleClient::holds(uint32_t epoch) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_linked && m_ready && m_role == RoamIsgwRole::ACTIVE && epoch != 0U && epoch == m_epoch;
}

/* Gets the epoch and ROAMING protocol version with which the gateway sends ISSI traffic to its home. */

bool RoleClient::fence(uint32_t& epoch, uint8_t& version) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_linked || !m_ready || m_role != RoamIsgwRole::ACTIVE || m_epoch == 0U)
        return false;

    epoch = m_epoch;
    version = m_version;
    return true;
}

/* Gets the epoch of the role held. */

uint32_t RoleClient::epoch() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_epoch;
}

/* Gets whether the home link is up and admitted the gateway. */

bool RoleClient::linked() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_linked;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Fills a status notice from the current state; the caller holds m_mutex. */

void RoleClient::noticeLocked(RoleStatusNotice& notice) const
{
    notice.version = m_version;
    notice.ready = m_ready;
    notice.role = m_role;
    notice.epoch = m_epoch;
}

/* Checks whether an epoch is older than another in 32-bit serial order. */

bool RoleClient::olderEpoch(uint32_t epoch, uint32_t than)
{
    return epoch != than && (uint32_t)(than - epoch) < 0x80000000U;
}
