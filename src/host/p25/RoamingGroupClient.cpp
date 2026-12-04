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
#include "common/network/RTPFNEHeader.h"
#include "common/Log.h"
#include "p25/RoamingGroupClient.h"

using namespace p25;
using namespace network;
using namespace network::roaming;

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

/** @brief Interval of the check that each accepted unit still holds its local affiliation, in milliseconds. */
const uint32_t GROUP_RECONCILE_MS = 1000U;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the RoamingGroupClient class. */

RoamingGroupClient::RoamingGroupClient(uint32_t timeoutMs) :
    m_mutex(),
    m_timeoutMs((timeoutMs > 0U) ? timeoutMs : ROAM_DEFAULT_HOME_TIMEOUT_MS),
    m_linkDown(false),
    m_reconcileMs(GROUP_RECONCILE_MS),
    m_groups(),
    m_units(),
    m_interest(),
    m_interestRefreshMs(0U),
    m_random(),
    m_provider(nullptr),
    m_sender(nullptr),
    m_versionProvider(nullptr),
    m_outcome(nullptr),
    m_lost(nullptr),
    m_holds(nullptr)
{
    std::random_device rd;
    m_random.seed(rd());
}

/* Sets the time to wait for the FNE's answer to a report. */

void RoamingGroupClient::setTimeout(uint32_t ms)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_timeoutMs = (ms > 0U) ? ms : ROAM_DEFAULT_HOME_TIMEOUT_MS;
}

/* Sets the callback that reports whether the FNE link negotiated P25 roaming. */

void RoamingGroupClient::setContextProvider(std::function<bool(RfssIdentity&)>&& provider)
{
    m_provider = provider;
}

/* Sets the callback that sends an encoded ROAMING message to the FNE. */

void RoamingGroupClient::setSender(std::function<bool(uint8_t, const uint8_t*, uint32_t)>&& sender)
{
    m_sender = sender;
}

/* Sets the callback that gets the ROAMING protocol version negotiated with the FNE at login. */

void RoamingGroupClient::setVersionProvider(std::function<uint8_t()>&& provider)
{
    m_versionProvider = provider;
}

/* Sets the callback that answers a pending affiliation on air. */

void RoamingGroupClient::setOutcomeCallback(std::function<bool(uint32_t, uint32_t, const SGID&, uint8_t, const GroupServiceProfile&)>&& callback)
{
    m_outcome = callback;
}

/* Sets the callback that releases an accepted affiliation whose group registration ended. */

void RoamingGroupClient::setLostCallback(std::function<void(uint32_t, uint32_t, const SGID&, uint8_t)>&& callback)
{
    m_lost = callback;
}

/* Sets the callback that checks whether a unit still holds its local affiliation. */

void RoamingGroupClient::setHoldsCallback(std::function<bool(uint32_t, uint32_t, const SUID&)>&& callback)
{
    m_holds = callback;
}

/* Requests an affiliation of a unit to a group homed in another system. */

RoamingGroupClient::AffResult RoamingGroupClient::affiliate(uint32_t wuid, const SUID& suid, const SGID& sgid, uint32_t wgid)
{
    // SUID::pack() and SGID::pack() mask each field, so an out-of-range identity would alias another key
    if (wuid == 0U || wgid == 0U || !suid.valid() || !SUID::validIdentity(suid.netId, suid.sysId) || !sgid.valid() || sgid.groupId == 0U) {
        LogError(LOG_P25, "P25 ROAMING, invalid group affiliation, srcId = %u, dstId = %u, sgid = $%05X.$%03X.$%04X", wuid, wgid,
            sgid.netId, sgid.sysId, sgid.groupId);
        return AffResult::NOT_CAPABLE;
    }

    if (!capable()) {
        return AffResult::NOT_CAPABLE;
    }

    const uint64_t key = sgid.pack();
    AffResult result = AffResult::PENDING;
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // two groups homed elsewhere cannot share one local talkgroup: their traffic would mix on air
        for (const auto& entry : m_units) {
            const Unit& other = entry.second;
            if (other.wuid != wuid && other.wgid == wgid && !(other.sgid == sgid)) {
                LogWarning(LOG_P25, "P25 ROAMING, group $%05X.$%03X.$%04X refused, local talkgroup %u already serves group $%05X.$%03X.$%04X, srcId = %u",
                    sgid.netId, sgid.sysId, sgid.groupId, wgid, other.sgid.netId, other.sgid.sysId, other.sgid.groupId, wuid);
                return AffResult::CONFLICT;
            }
        }

        auto existing = m_units.find(wuid);
        if (existing != m_units.end()) {
            Unit& unit = existing->second;
            if (unit.sgid == sgid && unit.suid == suid && unit.wgid == wgid) {
                // an SU retry while pending is quieted with ACK_RSP_FNE only
                if (!unit.accepted) {
                    return AffResult::PENDING;
                }

                auto group = m_groups.find(key);
                if (group != m_groups.end() && group->second.answered && group->second.status == RoamGroupStatus::REGISTERED) {
                    return AffResult::REGISTERED;
                }
            }

            // a unit moving between groups of one registration identity is moved at the FNE by the next report
            const Unit old = eraseUnit(wuid);
            if (!(old.suid == suid)) {
                Unit removal = old;
                queueReport(actions, NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL, removal);
            }
        }

        Group& group = m_groups[key];
        group.sgid = sgid;
        group.wgid = wgid;

        Unit unit;
        unit.wuid = wuid;
        unit.suid = suid;
        unit.sgid = sgid;
        unit.wgid = wgid;

        // a group already registered is answered at once; the report still counts the unit at the FNE
        if (group.answered && group.status == RoamGroupStatus::REGISTERED) {
            unit.accepted = true;
            unit.refreshMs = ROAM_HOST_GRP_REFRESH_MS;
            result = AffResult::REGISTERED;
        }

        queueReport(actions, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, unit);
        m_units[wuid] = unit;

        LogInfoEx(LOG_P25, "P25 ROAMING, group affiliation reported, srcId = %u, suid = $%05X.$%03X.$%06X, sgid = $%05X.$%03X.$%04X, dstId = %u, %s",
            wuid, suid.netId, suid.sysId, suid.unitId, sgid.netId, sgid.sysId, sgid.groupId, wgid,
            (result == AffResult::REGISTERED) ? "registered" : "pending");
    }

    runActions(actions);
    return result;
}

/* Releases a unit's affiliation and reports its removal. */

bool RoamingGroupClient::release(uint32_t wuid)
{
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_units.find(wuid) == m_units.end()) {
            return false;
        }

        Unit unit = eraseUnit(wuid);
        queueReport(actions, NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL, unit);
    }

    runActions(actions);
    return true;
}

/* Gets the group a unit is accepted on. */

bool RoamingGroupClient::acceptedGroup(uint32_t wuid, uint32_t wgid, SGID& sgid, uint8_t& status, GroupServiceProfile& profile) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto unit = m_units.find(wuid);
    if (unit == m_units.end() || !unit->second.accepted || unit->second.wgid != wgid) {
        return false;
    }

    sgid = unit->second.sgid;
    status = RoamGroupStatus::REGISTERING;
    profile = GroupServiceProfile();

    auto group = m_groups.find(sgid.pack());
    if (group != m_groups.end() && group->second.answered) {
        status = group->second.status;
        profile = group->second.profile;
    }
    return true;
}

/* Checks whether a unit's affiliation is pending. */

bool RoamingGroupClient::isPending(uint32_t wuid) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto unit = m_units.find(wuid);
    return unit != m_units.end() && !unit->second.accepted;
}

/* Gets the last status the FNE gave for a group. */

bool RoamingGroupClient::groupStatus(const SGID& sgid, uint8_t& status) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto group = m_groups.find(sgid.pack());
    if (group == m_groups.end() || !group->second.answered) {
        return false;
    }

    status = group->second.status;
    return true;
}

/* Finds the local talkgroup on which units of this site hold a group homed in another system. */

bool RoamingGroupClient::heldGroup(const SGID& sgid, uint32_t& wgid) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto& entry : m_units) {
        const Unit& unit = entry.second;
        if (unit.accepted && unit.sgid == sgid) {
            wgid = unit.wgid;
            return true;
        }
    }

    return false;
}

/* Checks whether a local talkgroup already serves another group homed in another system. */

bool RoamingGroupClient::servesOtherGroup(uint32_t wgid, const SGID& sgid) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto& entry : m_units) {
        if (entry.second.wgid == wgid && !(entry.second.sgid == sgid)) {
            return true;
        }
    }

    return false;
}

/* Processes a ROAMING message from the FNE. */

void RoamingGroupClient::processMessage(uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    if (data == nullptr || length == 0U) {
        LogWarning(LOG_P25, "P25 ROAMING, malformed host group message, subFunc = $%02X, dropped", subFunc);
        return;
    }

    // a version this build does not implement: a request is answered GEN_PROC_UNSUPPORTED, a response is dropped
    if (!P25Roaming::knownVersion(data[0U])) {
        uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
        const uint32_t len = P25Roaming::encodeVersionReject(subFunc, data, length, buffer, sizeof(buffer));
        if (len > 0U) {
            LogWarning(LOG_P25, "P25 ROAMING, unsupported version = %u, subFunc = $%02X, answered GEN_PROC_UNSUPPORTED", (uint32_t)data[0U], subFunc);

            const std::function<bool(uint8_t, const uint8_t*, uint32_t)> sender = m_sender;
            if (sender != nullptr) {
                sender(NET_SUBFUNC::ROAM_GEN_RSP, buffer, len);
            }
        }
        else {
            LogWarning(LOG_P25, "P25 ROAMING, unsupported version = %u, subFunc = $%02X, length = %u, dropped", (uint32_t)data[0U], subFunc, length);
        }

        return;
    }

    RoamingMessage msg;
    const RoamDecode::E decoded = P25Roaming::decode(subFunc, data, length, msg);
    if (decoded != RoamDecode::OK) {
        LogWarning(LOG_P25, "P25 ROAMING, malformed host group message, subFunc = $%02X, length = %u, status = %u, dropped", subFunc, length,
            (uint32_t)decoded);
        return;
    }

    std::vector<Delivery> outcomes;
    std::vector<Delivery> lost;
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        uint64_t key = 0U;

        if (msg.subFunc == NET_SUBFUNC::ROAM_GEN_RSP) {
            // an FNE whose ROAMING function predates the host exchange answers the report as an unknown procedure
            if (msg.rejectedSubFunc != NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) {
                return;
            }

            for (const auto& entry : m_units) {
                if (entry.second.txnId == msg.txnId) {
                    key = entry.second.sgid.pack();
                    break;
                }
            }

            auto group = m_groups.find(key);
            if (key == 0U || group == m_groups.end()) {
                return;
            }

            LogWarning(LOG_P25, "P25 ROAMING, FNE does not support host group mobility, group $%05X.$%03X.$%04X, txnId = %08X",
                group->second.sgid.netId, group->second.sgid.sysId, group->second.sgid.groupId, msg.txnId);
            group->second.status = RoamGroupStatus::UNSUPPORTED;
            group->second.answered = true;
            group->second.profile = GroupServiceProfile();
        }
        else if (msg.subFunc == NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP || msg.subFunc == NET_SUBFUNC::ROAM_HOST_GRP_STATUS) {
            key = msg.sgid.pack();
            auto group = m_groups.find(key);
            if (group == m_groups.end()) {
                LogDebug(LOG_P25, "P25 ROAMING, group $%05X.$%03X.$%04X status %u for a group not held, dropped", msg.sgid.netId,
                    msg.sgid.sysId, msg.sgid.groupId, (uint32_t)msg.groupStatus);
                return;
            }

            LogInfoEx(LOG_P25, "P25 ROAMING, group $%05X.$%03X.$%04X status %u, txnId = %08X", msg.sgid.netId, msg.sgid.sysId,
                msg.sgid.groupId, (uint32_t)msg.groupStatus, msg.txnId);
            group->second.status = msg.groupStatus;
            group->second.answered = (msg.groupStatus != RoamGroupStatus::REGISTERING);
            group->second.profile = (msg.groupStatus == RoamGroupStatus::REGISTERED) ? msg.profile : GroupServiceProfile();
        }
        else {
            LogWarning(LOG_P25, "P25 ROAMING, unexpected host group subFunc = $%02X, dropped", msg.subFunc);
            return;
        }

        applyStatus(actions, key, outcomes, lost);
    }

    runActions(actions);
    deliver(outcomes, lost);
}

/* Sets the groups homed in other systems this site holds without an affiliated unit. */

void RoamingGroupClient::setInterest(const std::vector<SGID>& groups)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_interest = groups;
    m_interestRefreshMs = 0U;
}

/* Updates timers by the passed number of milliseconds. */

void RoamingGroupClient::clock(uint32_t ms)
{
    const bool linkCapable = capable();

    std::vector<Delivery> outcomes;
    std::vector<Delivery> lost;
    std::vector<Unit> check;
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const bool linkRestored = m_linkDown && linkCapable;
        m_linkDown = !linkCapable;

        // without a roaming link the FNE holds none of this site's reports and no answer can arrive
        if (!linkCapable) {
            for (auto& entry : m_groups) {
                entry.second.status = RoamGroupStatus::UNREACHABLE;
                entry.second.answered = true;
                entry.second.profile = GroupServiceProfile();
            }
        }

        std::vector<uint32_t> timedOut;
        for (auto& entry : m_units) {
            Unit& unit = entry.second;
            if (!unit.accepted) {
                unit.elapsedMs += ms;
                if (!linkCapable || unit.elapsedMs >= m_timeoutMs) {
                    timedOut.push_back(unit.wuid);
                }
                else if (linkRestored) {
                    queueReport(actions, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, unit);
                }
                continue;
            }

            // a host that came back reports every accepted unit again; the FNE dropped them with the link
            if (linkRestored) {
                unit.refreshMs = ROAM_HOST_GRP_REFRESH_MS;
                queueReport(actions, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, unit);
                continue;
            }

            unit.refreshMs = (unit.refreshMs > ms) ? (unit.refreshMs - ms) : 0U;
            if (unit.refreshMs == 0U && linkCapable) {
                unit.refreshMs = ROAM_HOST_GRP_REFRESH_MS;
                queueReport(actions, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, unit);
            }
        }

        // groups held without an affiliated unit are reported as soon as the link can carry them, then refreshed
        m_interestRefreshMs = (m_interestRefreshMs > ms) ? (m_interestRefreshMs - ms) : 0U;
        if (linkCapable && !m_interest.empty() && (linkRestored || m_interestRefreshMs == 0U)) {
            m_interestRefreshMs = ROAM_HOST_GRP_REFRESH_MS;
            for (const SGID& sgid : m_interest) {
                Unit unit;
                unit.sgid = sgid;
                unit.suid.netId = sgid.netId;
                unit.suid.sysId = sgid.sysId;
                unit.suid.unitId = sgid.groupId;
                queueReport(actions, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, unit);
            }
        }

        // no answer within the timeout: the group home is treated as unreachable
        for (uint32_t wuid : timedOut) {
            Delivery d;
            d.status = RoamGroupStatus::UNREACHABLE;
            d.unit = eraseUnit(wuid);
            LogWarning(LOG_P25, "P25 ROAMING, group affiliation not answered, srcId = %u, sgid = $%05X.$%03X.$%04X", wuid,
                d.unit.sgid.netId, d.unit.sgid.sysId, d.unit.sgid.groupId);
            outcomes.push_back(d);
        }

        m_reconcileMs = (m_reconcileMs > ms) ? (m_reconcileMs - ms) : 0U;
        if (m_reconcileMs == 0U) {
            m_reconcileMs = GROUP_RECONCILE_MS;
            for (const auto& entry : m_units) {
                if (entry.second.accepted) {
                    check.push_back(entry.second);
                }
            }
        }
    }

    runActions(actions);
    deliver(outcomes, lost);

    // a deregistration, an expired registration, a move to another group or a site reset ends the local affiliation;
    //  the FNE learns it here, and the report expiry at the FNE covers a removal that is lost
    if (!check.empty() && m_holds != nullptr) {
        std::vector<Unit> gone;
        for (const Unit& unit : check) {
            if (!m_holds(unit.wuid, unit.wgid, unit.suid)) {
                gone.push_back(unit);
            }
        }

        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const Unit& unit : gone) {
                auto it = m_units.find(unit.wuid);
                if (it == m_units.end() || !it->second.accepted || !(it->second.suid == unit.suid) || it->second.wgid != unit.wgid ||
                    !(it->second.sgid == unit.sgid)) {
                    continue;
                }

                Unit removed = eraseUnit(unit.wuid);
                LogInfoEx(LOG_P25, "P25 ROAMING, group affiliation ended locally, srcId = %u, sgid = $%05X.$%03X.$%04X", unit.wuid,
                    unit.sgid.netId, unit.sgid.sysId, unit.sgid.groupId);
                queueReport(actions, NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL, removed);
            }
        }

        runActions(actions);
    }
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Gets whether the FNE link negotiated P25 roaming. */

bool RoamingGroupClient::capable() const
{
    RfssIdentity serving;
    return m_provider != nullptr && m_provider(serving) && serving.valid();
}

/* Generates a transaction ID. */

uint32_t RoamingGroupClient::nextTxnId()
{
    std::uniform_int_distribution<uint32_t> dist(1U, 0xFFFFFFFFU);
    return dist(m_random);
}

/* Queues a report or removal for a unit. */

void RoamingGroupClient::queueReport(ActionList& actions, uint8_t subFunc, Unit& unit)
{
    RoamingMessage msg;
    msg.subFunc = subFunc;
    msg.txnId = nextTxnId();
    msg.sgid = unit.sgid;
    msg.suid = unit.suid;
    if (subFunc == NET_SUBFUNC::ROAM_HOST_GRP_AFFIL) {
        unit.txnId = msg.txnId;
        unit.elapsedMs = 0U;
    }

    // encoded in the version negotiated on the link
    const uint8_t version = (m_versionProvider != nullptr) ? m_versionProvider() : ROAM_VERSION;
    msg.version = P25Roaming::knownVersion(version) ? version : ROAM_VERSION;

    uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
    const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
    if (length == 0U) {
        LogError(LOG_P25, "P25 ROAMING, failed to encode subFunc = $%02X, txnId = %08X", msg.subFunc, msg.txnId);
        return;
    }

    const std::function<bool(uint8_t, const uint8_t*, uint32_t)> sender = m_sender;
    const std::vector<uint8_t> bytes(buffer, buffer + length);
    actions.push_back([sender, subFunc, bytes]() {
        if (sender != nullptr) {
            sender(subFunc, bytes.data(), (uint32_t)bytes.size());
        }
    });
}

/* Removes a unit and drops its group when no unit references it. */

RoamingGroupClient::Unit RoamingGroupClient::eraseUnit(uint32_t wuid)
{
    Unit unit;
    auto it = m_units.find(wuid);
    if (it == m_units.end()) {
        return unit;
    }

    unit = it->second;
    m_units.erase(it);

    for (const auto& entry : m_units) {
        if (entry.second.sgid == unit.sgid) {
            return unit;
        }
    }

    m_groups.erase(unit.sgid.pack());
    return unit;
}

/* Applies a group status. */

void RoamingGroupClient::applyStatus(ActionList& actions, uint64_t key, std::vector<Delivery>& outcomes, std::vector<Delivery>& lost)
{
    auto group = m_groups.find(key);
    if (group == m_groups.end() || !group->second.answered) {
        return;
    }

    const uint8_t status = group->second.status;
    const GroupServiceProfile profile = group->second.profile;

    std::vector<uint32_t> resolved;
    std::vector<uint32_t> ended;
    for (const auto& entry : m_units) {
        const Unit& unit = entry.second;
        if (unit.sgid.pack() != key) {
            continue;
        }

        if (!unit.accepted) {
            resolved.push_back(unit.wuid);
        }
        else if (terminal(status)) {
            ended.push_back(unit.wuid);
        }
    }

    for (uint32_t wuid : resolved) {
        Delivery d;
        d.status = status;
        d.profile = profile;
        d.unit = eraseUnit(wuid);
        outcomes.push_back(d);
    }

    // UNREACHABLE keeps accepted units (voice is refused until registered again); a final status ends them
    for (uint32_t wuid : ended) {
        Delivery d;
        d.status = status;
        d.profile = profile;
        d.unit = eraseUnit(wuid);
        queueReport(actions, NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL, d.unit);
        lost.push_back(d);
    }
}

/* Delivers outcomes and losses to Control without the lock. */

void RoamingGroupClient::deliver(std::vector<Delivery>& outcomes, std::vector<Delivery>& lost)
{
    for (Delivery& d : outcomes) {
        bool accepted = false;
        if (m_outcome != nullptr) {
            accepted = m_outcome(d.unit.wuid, d.unit.wgid, d.unit.sgid, d.status, d.profile);
        }

        ActionList actions;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto current = m_units.find(d.unit.wuid);
            if (accepted && d.status == RoamGroupStatus::REGISTERED && current == m_units.end()) {
                Group& group = m_groups[d.unit.sgid.pack()];
                if (!group.answered) {
                    group.sgid = d.unit.sgid;
                    group.wgid = d.unit.wgid;
                    group.status = RoamGroupStatus::REGISTERED;
                    group.answered = true;
                    group.profile = d.profile;
                }

                d.unit.accepted = true;
                d.unit.refreshMs = ROAM_HOST_GRP_REFRESH_MS;
                m_units[d.unit.wuid] = d.unit;
            }
            // the FNE still counts the unit unless a new report of the same identity replaced it
            else if (current == m_units.end() || !(current->second.suid == d.unit.suid)) {
                queueReport(actions, NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL, d.unit);
            }
        }

        runActions(actions);
    }

    for (const Delivery& d : lost) {
        LogWarning(LOG_P25, "P25 ROAMING, group $%05X.$%03X.$%04X registration ended, status %u, srcId = %u, dstId = %u", d.unit.sgid.netId,
            d.unit.sgid.sysId, d.unit.sgid.groupId, (uint32_t)d.status, d.unit.wuid, d.unit.wgid);
        if (m_lost != nullptr) {
            m_lost(d.unit.wuid, d.unit.wgid, d.unit.sgid, d.status);
        }
    }
}

/* Checks whether a group status ends a registration. */

bool RoamingGroupClient::terminal(uint8_t status)
{
    return status == RoamGroupStatus::DISALLOWED || status == RoamGroupStatus::UNKNOWN || status == RoamGroupStatus::UNSUPPORTED ||
        status == RoamGroupStatus::HOME_DEREGISTERED || status == RoamGroupStatus::REJECTED;
}
