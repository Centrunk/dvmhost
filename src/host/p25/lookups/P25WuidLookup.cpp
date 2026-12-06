// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Modem Host Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "Defines.h"
#include "common/p25/P25Defines.h"
#include "p25/lookups/P25WuidLookup.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::lookups;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the P25WuidLookup class. */

P25WuidLookup::P25WuidLookup() :
    m_mutex(),
    m_start(0U),
    m_end(0U),
    m_knownStart(0U),
    m_knownEnd(0U),
    m_systemRanges(),
    m_systemRangesLogin(0U),
    m_bySuid(),
    m_byWuid()
{
    /* stub */
}

/* Validates a WUID pool range. */

bool P25WuidLookup::validRange(uint32_t start, uint32_t end)
{
    // $000000 is "No one" (TIA-102.BAAC-C); WUID_FNE and above are reserved special WUIDs
    return (start > 0U) && (start <= end) && (end < WUID_FNE);
}

/* Configures the WUID pool and clears all assignments. */

bool P25WuidLookup::setPool(uint32_t start, uint32_t end)
{
    std::lock_guard<std::mutex> lock(m_mutex);

    m_bySuid.clear();
    m_byWuid.clear();

    if (!validRange(start, end)) {
        m_start = 0U;
        m_end = 0U;
        return false;
    }

    m_start = start;
    m_end = end;
    return true;
}

/* Removes the pool and all assignments. */

void P25WuidLookup::clear()
{
    std::lock_guard<std::mutex> lock(m_mutex);

    m_bySuid.clear();
    m_byWuid.clear();
    m_start = 0U;
    m_end = 0U;
}

/* Gets the first WUID of the pool. */

uint32_t P25WuidLookup::poolStart() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_start;
}

/* Gets the last WUID of the pool. */

uint32_t P25WuidLookup::poolEnd() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_end;
}

/* Allocates a WUID for a roaming SU. */

uint32_t P25WuidLookup::allocate(const SUID& suid)
{
    std::lock_guard<std::mutex> lock(m_mutex);

    if (m_start == 0U) {
        return 0U;
    }

    // re-registration retains the existing WUID
    auto existing = m_bySuid.find(key(suid));
    if (existing != m_bySuid.end()) {
        return existing->second;
    }

    const uint32_t candidate = lowestFree();
    if (candidate == 0U) {
        return 0U;
    }

    m_bySuid[key(suid)] = candidate;
    m_byWuid[candidate] = suid;
    return candidate;
}

/* Assigns a WUID chosen elsewhere to a roaming SU. */

bool P25WuidLookup::assign(const SUID& suid, uint32_t wuid, uint32_t& previous)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    previous = 0U;

    if (m_start == 0U || wuid < m_start || wuid > m_end) {
        return false;
    }

    // a WUID names one SU at a time
    auto holder = m_byWuid.find(wuid);
    if (holder != m_byWuid.end()) {
        return key(holder->second) == key(suid);
    }

    // an SU holds one WUID at a time
    auto existing = m_bySuid.find(key(suid));
    if (existing != m_bySuid.end()) {
        previous = existing->second;
        m_byWuid.erase(existing->second);
    }

    m_bySuid[key(suid)] = wuid;
    m_byWuid[wuid] = suid;
    return true;
}

/* Gets the WUID an SU would be assigned. */

uint32_t P25WuidLookup::candidate(const SUID& suid) const
{
    std::lock_guard<std::mutex> lock(m_mutex);

    auto existing = m_bySuid.find(key(suid));
    if (existing != m_bySuid.end()) {
        return existing->second;
    }

    return lowestFree();
}

/* Releases an assigned WUID. */

bool P25WuidLookup::release(uint32_t wuid)
{
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_byWuid.find(wuid);
    if (it == m_byWuid.end()) {
        return false;
    }

    m_bySuid.erase(key(it->second));
    m_byWuid.erase(it);
    return true;
}

/* Finds the WUID assigned to an SUID. */

bool P25WuidLookup::findBySuid(const SUID& suid, uint32_t& wuid) const
{
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_bySuid.find(key(suid));
    if (it == m_bySuid.end()) {
        return false;
    }

    wuid = it->second;
    return true;
}

/* Finds the SUID assigned to a WUID. */

bool P25WuidLookup::findByWuid(uint32_t wuid, SUID& suid) const
{
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_byWuid.find(wuid);
    if (it == m_byWuid.end()) {
        return false;
    }

    suid = it->second;
    return true;
}

/* Determines whether a WUID can be assigned to a SUID, without assigning it. */

bool P25WuidLookup::canAllocate(const SUID& suid) const
{
    std::lock_guard<std::mutex> lock(m_mutex);

    if (m_start == 0U) {
        return false;
    }

    if (m_bySuid.find(key(suid)) != m_bySuid.end()) {
        return true;
    }

    return (uint64_t)m_byWuid.size() < ((uint64_t)m_end - (uint64_t)m_start + 1U);
}

/* Determines whether a WUID lies within the configured pool. */

bool P25WuidLookup::isPoolWuid(uint32_t wuid) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return (m_start != 0U) && (wuid >= m_start) && (wuid <= m_end);
}

/* Records the roaming WUID range this site is configured with, whether or not roaming is in effect. */

bool P25WuidLookup::setKnownRange(uint32_t start, uint32_t end)
{
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!validRange(start, end)) {
        m_knownStart = 0U;
        m_knownEnd = 0U;
        return false;
    }

    m_knownStart = start;
    m_knownEnd = end;
    return true;
}

/* Determines whether a WUID lies within the roaming WUID range this site is configured with. */

bool P25WuidLookup::isKnownRangeWuid(uint32_t wuid) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return (m_knownStart != 0U) && (wuid >= m_knownStart) && (wuid <= m_knownEnd);
}

/* Records the roaming WUID ranges of the system the FNE reported. */

void P25WuidLookup::setSystemRanges(const std::vector<std::pair<uint32_t, uint32_t>>& ranges, uint32_t login)
{
    std::lock_guard<std::mutex> lock(m_mutex);

    m_systemRanges.clear();
    for (const auto& range : ranges) {
        if (validRange(range.first, range.second)) {
            m_systemRanges.push_back(range);
        }
    }

    m_systemRangesLogin = login;
}

/* Determines whether a WUID lies within a roaming WUID range the FNE reported on a login. */

bool P25WuidLookup::isSystemRangeWuid(uint32_t wuid, uint32_t login) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (login != m_systemRangesLogin) {
        return false;
    }

    for (const auto& range : m_systemRanges) {
        if (wuid >= range.first && wuid <= range.second) {
            return true;
        }
    }

    return false;
}

/* Gets the number of roaming WUID ranges the FNE reported. */

uint32_t P25WuidLookup::systemRangeCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return (uint32_t)m_systemRanges.size();
}

/* Gets the number of assigned WUIDs. */

uint32_t P25WuidLookup::count() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return (uint32_t)m_byWuid.size();
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Packs an SUID into a 56-bit map key. */

uint64_t P25WuidLookup::key(const SUID& suid)
{
    return ((uint64_t)(suid.netId & 0xFFFFFU) << 36) +
        ((uint64_t)(suid.sysId & 0xFFFU) << 24) +
        (uint64_t)(suid.unitId & 0xFFFFFFU);
}

/* Finds the lowest pool WUID no SU holds. */

uint32_t P25WuidLookup::lowestFree() const
{
    if (m_start == 0U) {
        return 0U;
    }

    // walk the ordered assignments for the lowest gap in the pool
    uint32_t candidate = m_start;
    for (const auto& entry : m_byWuid) {
        if (entry.first == candidate) {
            candidate++;
        }
        else if (entry.first > candidate) {
            break;
        }
    }

    return (candidate > m_end) ? 0U : candidate;
}
