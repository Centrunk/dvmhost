// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "Defines.h"
#include "network/roaming/P25RoamingTransaction.h"
#include "network/roaming/P25Roaming.h"

using namespace network;
using namespace network::roaming;

#include <algorithm>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Starts the schedule for a request sent now. */

void RetransmitTimer::start(uint64_t nowMs)
{
    intervalMs = ROAM_RETRANSMIT_T1_MS;
    nextMs = nowMs + ROAM_RETRANSMIT_T1_MS;
}

/* Stops the schedule. */

void RetransmitTimer::stop()
{
    intervalMs = 0U;
    nextMs = 0U;
}

/* Checks whether a retransmission is due and, when it is, schedules the next one. */

bool RetransmitTimer::due(uint64_t nowMs)
{
    if (intervalMs == 0U || nowMs < nextMs) {
        return false;
    }

    intervalMs = std::min<uint32_t>(intervalMs * 2U, ROAM_RETRANSMIT_T2_MS);
    nextMs = nowMs + intervalMs;
    return true;
}

/* Initializes a new instance of the P25RoamingAnswerCache class. */

P25RoamingAnswerCache::P25RoamingAnswerCache(uint32_t maxEntries) :
    m_maxEntries((maxEntries > 0U) ? maxEntries : 1U),
    m_entries(),
    m_order()
{
    /* stub */
}

/* Finds the answer given to an earlier copy of a request. */

bool P25RoamingAnswerCache::find(uint64_t linkKey, uint8_t subFunc, const uint8_t* request, uint32_t length, uint64_t nowMs,
    uint8_t& rspSubFunc, std::vector<uint8_t>& rsp) const
{
    uint32_t txnId = 0U;
    if (request == nullptr || !readTxnId(request, length, txnId)) {
        return false;
    }

    auto it = m_entries.find(Key(linkKey, subFunc, txnId));
    if (it == m_entries.end() || nowMs >= it->second.storedMs + ROAM_ANSWER_HOLD_MS) {
        return false;
    }

    // a retransmission repeats the request exactly; another request reusing the transaction ID is a new request
    const Entry& entry = it->second;
    if (entry.request.size() != length || !std::equal(entry.request.begin(), entry.request.end(), request)) {
        return false;
    }

    rspSubFunc = entry.rspSubFunc;
    rsp = entry.rsp;
    return true;
}

/* Records the answer to a request. */

void P25RoamingAnswerCache::store(uint64_t linkKey, uint8_t subFunc, const std::vector<uint8_t>& request, uint8_t rspSubFunc,
    const uint8_t* rsp, uint32_t rspLength, uint64_t nowMs)
{
    uint32_t txnId = 0U;
    if (rsp == nullptr || rspLength == 0U || !readTxnId(request.data(), (uint32_t)request.size(), txnId)) {
        return;
    }

    expire(nowMs);
    while (m_entries.size() >= m_maxEntries && !m_order.empty()) {
        const std::pair<Key, uint64_t> oldest = m_order.front();
        m_order.pop_front();
        auto it = m_entries.find(oldest.first);
        if (it != m_entries.end() && it->second.storedMs == oldest.second) {
            m_entries.erase(it);
        }
    }

    const Key key(linkKey, subFunc, txnId);
    Entry& entry = m_entries[key];
    entry.request = request;
    entry.rspSubFunc = rspSubFunc;
    entry.rsp.assign(rsp, rsp + rspLength);
    entry.storedMs = nowMs;
    m_order.push_back(std::make_pair(key, nowMs));
}

/* Drops answers older than ROAM_ANSWER_HOLD_MS. */

void P25RoamingAnswerCache::expire(uint64_t nowMs)
{
    // recording times only grow, so the oldest entries are at the front; a key recorded again keeps only its newest time
    while (!m_order.empty() && nowMs >= m_order.front().second + ROAM_ANSWER_HOLD_MS) {
        const std::pair<Key, uint64_t> oldest = m_order.front();
        m_order.pop_front();
        auto it = m_entries.find(oldest.first);
        if (it != m_entries.end() && it->second.storedMs == oldest.second) {
            m_entries.erase(it);
        }
    }
}

/* Drops every answer given on a link. */

void P25RoamingAnswerCache::eraseLink(uint64_t linkKey)
{
    for (auto it = m_entries.begin(); it != m_entries.end();) {
        it = (std::get<0>(it->first) == linkKey) ? m_entries.erase(it) : std::next(it);
    }
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Reads the transaction ID from the common header of a request. */

bool P25RoamingAnswerCache::readTxnId(const uint8_t* request, uint32_t length, uint32_t& txnId)
{
    uint8_t version = 0U;
    uint8_t hopCount = 0U;
    return request != nullptr && P25Roaming::decodeHeader(request, length, version, hopCount, txnId) == RoamDecode::OK;
}
