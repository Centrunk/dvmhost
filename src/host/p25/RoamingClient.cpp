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
#include "p25/RoamingClient.h"

using namespace p25;
using namespace network;
using namespace network::roaming;

#include <algorithm>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the RoamingClient class. */

RoamingClient::RoamingClient(uint32_t homeTimeoutMs) :
    m_mutex(),
    m_homeTimeoutMs((homeTimeoutMs > 0U) ? homeTimeoutMs : ROAM_DEFAULT_HOME_TIMEOUT_MS),
    m_linkDown(false),
    m_pending(),
    m_roamers(),
    m_holdOff(),
    m_deregs(),
    m_wuidQueries(),
    m_presence(),
    m_nowMs(0U),
    m_answers(ROAM_HOST_ANSWER_CACHE_MAX),
    m_random(),
    m_provider(nullptr),
    m_sender(nullptr),
    m_versionProvider(nullptr),
    m_wuidProvider(nullptr),
    m_outcome(nullptr),
    m_homeDereg(nullptr),
    m_regCmd(nullptr),
    m_forcedExpiry(nullptr),
    m_presenceCheck(nullptr),
    m_wuidBinding(nullptr)
{
    std::random_device rd;
    m_random.seed(rd());
}

/* Sets roamingHomeTimeout. */

void RoamingClient::setHomeTimeout(uint32_t ms)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_homeTimeoutMs = (ms > 0U) ? ms : ROAM_DEFAULT_HOME_TIMEOUT_MS;
}

/* Gets roamingHomeTimeout. */

uint32_t RoamingClient::homeTimeout() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_homeTimeoutMs;
}

/* Sets the callback that fills the serving RFSS identity and reports link capability. */

void RoamingClient::setContextProvider(std::function<bool(RfssIdentity&)>&& provider)
{
    m_provider = provider;
}

/* Sets the callback that sends an encoded ROAMING message to the FNE. */

void RoamingClient::setSender(std::function<bool(uint8_t, const uint8_t*, uint32_t)>&& sender)
{
    m_sender = sender;
}

/* Sets the callback that gets the ROAMING protocol version negotiated with the FNE at login. */

void RoamingClient::setVersionProvider(std::function<uint8_t()>&& provider)
{
    m_versionProvider = provider;
}

/* Sets the callback that gets the WUID a Serving Registration offers when the FNE assigns this site's roaming WUIDs. */

void RoamingClient::setWuidProvider(std::function<bool(const SUID&, uint32_t&)>&& provider)
{
    m_wuidProvider = provider;
}

/* Sets the callback that applies a Serving Registration outcome on air. */

void RoamingClient::setOutcomeCallback(std::function<bool(const SUID&, Outcome, const Profile&, bool)>&& callback)
{
    m_outcome = callback;
}

/* Sets the callback that releases an SU on Home Deregistration. */

void RoamingClient::setHomeDeregCallback(std::function<bool(const SUID&, uint8_t)>&& callback)
{
    m_homeDereg = callback;
}

/* Sets the callback that sends U_REG_CMD to an SU's WUID. */

void RoamingClient::setRegCmdCallback(std::function<bool(const SUID&)>&& callback)
{
    m_regCmd = callback;
}

/* Sets the callback that releases an SU that did not answer a Forced query or a presence check. */

void RoamingClient::setForcedExpiryCallback(std::function<void(const SUID&)>&& callback)
{
    m_forcedExpiry = callback;
}

/* Sets the callback that airs one Radio Check for the presence check of a Confirmed query. */

void RoamingClient::setPresenceCheckCallback(std::function<bool(const SUID&)>&& callback)
{
    m_presenceCheck = callback;
}

/* Sets the callback that receives the answer to a WUID binding query. */

void RoamingClient::setWuidBindingCallback(std::function<void(uint32_t, bool, const SUID&, const SGID&)>&& callback)
{
    m_wuidBinding = callback;
}

/* Requests Serving Registration for a roaming SU. */

RoamingClient::RequestResult RoamingClient::requestRegistration(const SUID& suid, bool confirmed)
{
    // validate before any lookup; SUID::pack() masks each field, so an out-of-range SUID would alias another SU's key
    if (!suid.valid()) {
        LogError(LOG_P25, "P25 ROAMING, SUID out of range, Serving Registration not sent, suid = $%05X.$%03X.$%06X", suid.netId,
            suid.sysId, suid.unitId);
        return RequestResult::NOT_CAPABLE;
    }

    RfssIdentity serving;
    const bool capable = context(serving);
    const uint64_t key = suid.pack();

    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // a registration from the SU answers an outstanding Forced query
        if (confirmed) {
            auto roamer = m_roamers.find(key);
            if (roamer != m_roamers.end()) {
                roamer->second.forcedMs = 0U;
            }
        }

        // retries while pending are answered with ACK_RSP_FNE only
        auto pending = m_pending.find(key);
        if (pending != m_pending.end()) {
            // A registration from the SU is a new registration trigger: a Not Confirmed refresh or resync still pending
            //  is superseded by a Confirmed request in a new transaction (BACA-B-2 5.5.1(1)(a)(i)), because the home
            //  answers Not Confirmed with MME_MUST_CONFIRM_SU_PRESENCE when it records the SU elsewhere. Only the new
            //  transaction's answer reaches the SU; an answer to the superseded one is then stale and changes nothing.
            auto hold = m_holdOff.find(key);
            const bool heldOff = (hold != m_holdOff.end() && !hold->second.deregistered);
            if (!confirmed || pending->second.onAir || !capable || heldOff) {
                if (confirmed) {
                    pending->second.onAir = true;
                }
                return RequestResult::PENDING;
            }

            LogInfoEx(LOG_P25, "P25 ROAMING, SU registered while a Not Confirmed Serving Registration was pending, superseded, suid = $%05X.$%03X.$%06X, txnId = %08X",
                suid.netId, suid.sysId, suid.unitId, pending->second.txnId);
            m_pending.erase(pending);
        }

        // no new request within RetryTime of a FAILED outcome; the marker a deregistration leaves
        //  does not hold off a new request, whose own response then supersedes the abandoned transaction
        auto hold = m_holdOff.find(key);
        if (hold != m_holdOff.end() && hold->second.deregistered) {
            m_holdOff.erase(hold);
        }
        else if (hold != m_holdOff.end()) {
            return RequestResult::HELD_OFF;
        }

        if (!capable) {
            // the next clock() that sees the link capable again resynchronises every held roamer
            m_linkDown = true;
            return RequestResult::NOT_CAPABLE;
        }

        // a Serving Deregistration of the SU still retransmitting must not reach the home after this registration
        for (auto dereg = m_deregs.begin(); dereg != m_deregs.end();) {
            dereg = (dereg->second.suid == suid) ? m_deregs.erase(dereg) : std::next(dereg);
        }

        Pending entry;
        entry.suid = suid;
        entry.txnId = nextTxnId();
        entry.onAir = confirmed;

        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        msg.txnId = entry.txnId;
        msg.suid = suid;
        msg.serving = serving;
        msg.presence = confirmed ? RoamPresence::CONFIRMED : RoamPresence::NOT_CONFIRMED;

        // when the FNE assigns this site's WUIDs it is told the WUID the site holds or would take
        msg.hasWuid = (m_wuidProvider != nullptr) && m_wuidProvider(suid, msg.wuid);
        LogInfoEx(LOG_P25, "P25 ROAMING, Serving Registration to home, suid = $%05X.$%03X.$%06X, txnId = %08X, presence = %u",
            suid.netId, suid.sysId, suid.unitId, entry.txnId, msg.presence);
        queueRequest(actions, msg, entry);
        m_pending[key] = entry;
    }

    runActions(actions);
    return RequestResult::SENT;
}

/* Ends a home-registered roamer's registration here and tells the home. */

bool RoamingClient::servingDeregistration(const SUID& suid)
{
    if (!suid.valid()) {
        return false;
    }

    const uint64_t key = suid.pack();
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const bool held = m_roamers.erase(key) > 0U;
        auto pending = m_pending.find(key);
        if (pending != m_pending.end()) {
            // the SU leaves before the home answered its first registration: a late success must still be
            //  deregistered, or the home records the SU as served here until expires
            if (!held) {
                HoldOff hold;
                hold.remainingMs = ROAM_RETRY_TIME_MS;
                hold.txnId = pending->second.txnId;
                hold.denied = true;
                hold.deregistered = true;
                m_holdOff[key] = hold;
            }

            m_pending.erase(pending);
        }

        if (!held) {
            return false;
        }
    }

    return sendServingDereg(suid);
}

/* Forgets a roamer without any network message. */

void RoamingClient::forget(const SUID& suid)
{
    if (!suid.valid()) {
        return;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    m_roamers.erase(suid.pack());
    m_pending.erase(suid.pack());
}

/* Gets whether an SU is registered here through its home. */

bool RoamingClient::isRoamer(const SUID& suid) const
{
    if (!suid.valid()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    return m_roamers.find(suid.pack()) != m_roamers.end();
}

/* Gets whether a Serving Registration is pending. */

bool RoamingClient::isPending(const SUID& suid) const
{
    if (!suid.valid()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    return m_pending.find(suid.pack()) != m_pending.end();
}

/* Gets the service profile the home returned for a roamer registered here. */

bool RoamingClient::roamerProfile(const SUID& suid, Profile& profile) const
{
    if (!suid.valid()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_roamers.find(suid.pack());
    if (it == m_roamers.end()) {
        return false;
    }

    profile = it->second.profile;
    return true;
}

/* Records the radio inhibited condition of a roamer registered here. */

bool RoamingClient::setRoamerInhibited(const SUID& suid, bool inhibited)
{
    if (!suid.valid()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_roamers.find(suid.pack());
    if (it == m_roamers.end()) {
        return false;
    }

    it->second.profile.inhibited = inhibited;
    return true;
}

/* Gets every roamer registered here through its home. */

std::vector<SUID> RoamingClient::roamers() const
{
    std::vector<SUID> list;
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto& entry : m_roamers) {
        list.push_back(entry.second.suid);
    }
    return list;
}

/* Asks the FNE which SU a system WUID is bound to. */

bool RoamingClient::queryWuid(uint32_t wuid)
{
    if (wuid == 0U || wuid > ROAM_MAX_WUID) {
        return false;
    }

    RfssIdentity serving;
    if (!context(serving)) {
        return false;
    }

    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // an SU retry while the query is open is covered by the query already sent
        if (m_wuidQueries.find(wuid) != m_wuidQueries.end()) {
            return true;
        }

        WuidQuery entry;
        entry.wuid = wuid;
        entry.txnId = nextTxnId();

        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_HOST_WUID_QUERY;
        msg.txnId = entry.txnId;
        msg.wuid = wuid;
        if (!encode(msg, entry.bytes)) {
            return false;
        }

        LogInfoEx(LOG_P25, "P25 ROAMING, WUID binding query to FNE, wuid = %u, txnId = %08X", wuid, entry.txnId);
        entry.resend.start(m_nowMs);
        queueBytes(actions, msg.subFunc, entry.bytes);
        m_wuidQueries[wuid] = entry;
    }

    runActions(actions);
    return true;
}

/* Ends the presence check of a Confirmed query because the SU answered on air. */

bool RoamingClient::presenceConfirmed(const SUID& suid)
{
    if (!suid.valid()) {
        return false;
    }

    PresenceCheck check;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_presence.find(suid.pack());

        // an SU released meanwhile is answered as not present by clock()
        if (it == m_presence.end() || m_roamers.find(suid.pack()) == m_roamers.end()) {
            return false;
        }

        check = it->second;
        m_presence.erase(it);
    }

    LogInfoEx(LOG_P25, "P25 ROAMING, SU answered the presence check of a Confirmed query, suid = $%05X.$%03X.$%06X, Radio Checks sent = %u",
        suid.netId, suid.sysId, suid.unitId, check.sends);
    answerPresence(check.suid, check.waiters, true);
    return true;
}

/* Gets whether the presence check of a Confirmed query is running for an SU. */

bool RoamingClient::isPresenceCheck(const SUID& suid) const
{
    if (!suid.valid()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    return m_presence.find(suid.pack()) != m_presence.end();
}

/* Processes a ROAMING message from the FNE. */

void RoamingClient::processMessage(uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    if (data == nullptr || length == 0U) {
        LogWarning(LOG_P25, "P25 ROAMING, malformed message, subFunc = $%02X, dropped", subFunc);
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

    // an unknown request is answered GEN_PROC_UNSUPPORTED; an unknown response is dropped (BACA 5.5 Gen Req 4-5)
    if (P25Roaming::messageLength(subFunc) == 0U) {
        uint8_t version = 0U;
        uint8_t hopCount = 0U;
        uint32_t txnId = 0U;
        if (P25Roaming::isRequest(subFunc) && P25Roaming::decodeHeader(data, length, version, hopCount, txnId) == RoamDecode::OK) {
            RoamingMessage rsp;
            rsp.subFunc = NET_SUBFUNC::ROAM_GEN_RSP;
            rsp.txnId = txnId;
            rsp.rejectedSubFunc = subFunc;
            rsp.result = RoamResult::GEN_PROC_UNSUPPORTED;
            ActionList actions;
            queueSend(actions, rsp);
            runActions(actions);
        }
        else {
            LogWarning(LOG_P25, "P25 ROAMING, unknown response or malformed request subFunc = $%02X, length = %u, dropped", subFunc, length);
        }
        return;
    }

    RoamingMessage msg;
    const RoamDecode::E status = P25Roaming::decode(subFunc, data, length, msg);
    if (status != RoamDecode::OK) {
        LogWarning(LOG_P25, "P25 ROAMING, malformed message, subFunc = $%02X, length = %u, status = %u, dropped", subFunc, length, (uint32_t)status);
        return;
    }

    switch (msg.subFunc) {
    case NET_SUBFUNC::ROAM_SERVING_REG_RSP:
        handleRegResponse(msg, false);
        break;
    case NET_SUBFUNC::ROAM_GEN_RSP:
        if (msg.rejectedSubFunc == NET_SUBFUNC::ROAM_SERVING_REG) {
            handleRegResponse(msg, true);
        }
        // an FNE built before the WUID binding query answers it as an unknown procedure
        else if (msg.rejectedSubFunc == NET_SUBFUNC::ROAM_HOST_WUID_QUERY) {
            handleWuidResponse(msg);
        }
        break;
    case NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP:
        handleWuidResponse(msg);
        break;
    case NET_SUBFUNC::ROAM_SERVING_DEREG_RSP:
        // any response completes a Serving Deregistration (BACA 5.5.4(3))
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_deregs.erase(msg.txnId);
        }
        LogInfoEx(LOG_P25, "P25 ROAMING, Serving Deregistration complete, suid = $%05X.$%03X.$%06X, txnId = %08X, result = $%02X",
            msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId, msg.result);
        break;
    case NET_SUBFUNC::ROAM_HOME_DEREG:
    case NET_SUBFUNC::ROAM_QUERY:
        {
            // a retransmission of a request already answered gets the same answer and changes nothing: no second
            //  release, and no second U_REG_CMD for a Forced query
            const std::vector<uint8_t> request(data, data + length);
            uint8_t rspSubFunc = 0U;
            std::vector<uint8_t> rsp;
            bool answered = false;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                answered = m_answers.find(0U, msg.subFunc, data, length, m_nowMs, rspSubFunc, rsp);
            }

            if (answered) {
                LogInfoEx(LOG_P25, "P25 ROAMING, retransmitted request subFunc = $%02X, txnId = %08X, answered again", msg.subFunc, msg.txnId);
                ActionList actions;
                queueBytes(actions, rspSubFunc, rsp);
                runActions(actions);
            }
            else if (msg.subFunc == NET_SUBFUNC::ROAM_HOME_DEREG) {
                handleHomeDereg(msg, request);
            }
            else {
                handleQuery(msg, request);
            }
        }
        break;
    default:
        LogWarning(LOG_P25, "P25 ROAMING, unexpected subFunc = $%02X at a serving host, dropped", msg.subFunc);
        break;
    }
}

/* Updates timers by the passed number of milliseconds. */

void RoamingClient::clock(uint32_t ms)
{
    RfssIdentity serving;
    const bool capable = context(serving);

    std::vector<Pending> failed;
    std::vector<SUID> forcedExpired;
    std::vector<uint32_t> unanswered;
    std::vector<SUID> presenceResend;
    std::vector<PresenceCheck> presenceEnded;
    std::vector<SUID> presenceSilent;
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_nowMs += ms;
        m_answers.expire(m_nowMs);

        // resynchronise only after the link was seen down; a link never seen down needs no resync
        const bool linkRestored = m_linkDown && capable;
        m_linkDown = !capable;

        for (auto it = m_pending.begin(); it != m_pending.end();) {
            it->second.elapsedMs += ms;

            // without a roaming link no response can arrive, so a pending entry completes as FAILED at once
            if (!capable || it->second.elapsedMs >= m_homeTimeoutMs) {
                failed.push_back(it->second);
                it = m_pending.erase(it);
            }
            else {
                // retransmitted unchanged until answered or timed out (BACA-B-2 5.5 Gen Req 1, Table 58 T1 and T2)
                if (!it->second.bytes.empty() && it->second.resend.due(m_nowMs)) {
                    queueBytes(actions, NET_SUBFUNC::ROAM_SERVING_REG, it->second.bytes);
                }
                ++it;
            }
        }

        // A Serving Deregistration is retransmitted until answered; one that times out or loses the link is treated as
        //  answered, the timeout policy BACA 5.5.4(4) allows, and the home's record lapses at expires at the latest.
        for (auto it = m_deregs.begin(); it != m_deregs.end();) {
            it->second.elapsedMs += ms;
            if (!capable || it->second.elapsedMs >= m_homeTimeoutMs) {
                LogWarning(LOG_P25, "P25 ROAMING, Serving Deregistration %s, suid = $%05X.$%03X.$%06X, txnId = %08X, treated as complete",
                    capable ? "timed out" : "lost with the FNE link", it->second.suid.netId, it->second.suid.sysId, it->second.suid.unitId,
                    it->first);
                it = m_deregs.erase(it);
                continue;
            }

            if (it->second.resend.due(m_nowMs)) {
                queueBytes(actions, NET_SUBFUNC::ROAM_SERVING_DEREG, it->second.bytes);
            }
            ++it;
        }

        // a WUID binding query is retransmitted unchanged until answered; one that times out or loses the link is
        //  reported as not bound, so the SU is commanded to register
        for (auto it = m_wuidQueries.begin(); it != m_wuidQueries.end();) {
            it->second.elapsedMs += ms;
            if (!capable || it->second.elapsedMs >= m_homeTimeoutMs) {
                LogWarning(LOG_P25, "P25 ROAMING, WUID binding query %s, wuid = %u, txnId = %08X, not bound", capable ? "timed out" : "lost with the FNE link",
                    it->first, it->second.txnId);
                unanswered.push_back(it->first);
                it = m_wuidQueries.erase(it);
                continue;
            }

            if (it->second.resend.due(m_nowMs)) {
                queueBytes(actions, NET_SUBFUNC::ROAM_HOST_WUID_QUERY, it->second.bytes);
            }
            ++it;
        }

        for (auto it = m_holdOff.begin(); it != m_holdOff.end();) {
            if (it->second.remainingMs <= ms) {
                it = m_holdOff.erase(it);
            }
            else {
                it->second.remainingMs -= ms;
                ++it;
            }
        }

        // A presence check repeats its Radio Check until the SU answers or every transmission went unanswered
        //  (TIA-102.AABD-B 13.2.1). An SU that never answered is not present: the queries waiting on it are answered
        //  MME_SU_UNKNOWN and it is released as if deregistered, which that answer itself tells the home, so no
        //  Serving Deregistration is sent (TIA-102.BACA-B 5.5.3(2)(b)(iv)(1)). An SU released here meanwhile ends
        //  its check as not present at once.
        for (auto it = m_presence.begin(); it != m_presence.end();) {
            PresenceCheck& check = it->second;
            check.elapsedMs += ms;
            const bool held = m_roamers.find(it->first) != m_roamers.end();
            if (!held || check.elapsedMs >= ROAM_PRESENCE_CHECK_MS) {
                if (held) {
                    // a pending refresh must not re-register an SU that is being released
                    m_pending.erase(it->first);
                    m_roamers.erase(it->first);
                    presenceSilent.push_back(check.suid);
                }

                presenceEnded.push_back(check);
                it = m_presence.erase(it);
                continue;
            }

            if (check.sends < ROAM_PRESENCE_CHECK_SENDS && check.elapsedMs >= check.sends * ROAM_PRESENCE_CHECK_INTERVAL_MS) {
                check.sends++;
                presenceResend.push_back(check.suid);
            }
            ++it;
        }

        for (auto it = m_roamers.begin(); it != m_roamers.end();) {
            Roamer& roamer = it->second;
            if (roamer.forcedMs > 0U) {
                if (roamer.forcedMs <= ms) {
                    // a pending refresh must not re-register an SU that is being deregistered
                    forcedExpired.push_back(roamer.suid);
                    m_pending.erase(it->first);
                    it = m_roamers.erase(it);
                    continue;
                }

                roamer.forcedMs -= ms;
            }

            const bool pending = m_pending.find(it->first) != m_pending.end();
            auto hold = m_holdOff.find(it->first);
            const bool heldOff = (hold != m_holdOff.end() && !hold->second.deregistered);
            if (linkRestored && !pending && !heldOff) {
                // on reconnect the host re-registers every roamer it holds
                startRefresh(actions, roamer, serving);
            }
            else if (linkRestored && !pending) {
                // a roamer whose registration failed within RetryTime is re-registered once the hold-off lapses, not
                //  before (BACA-B-2 5.5 Gen Req 11)
                roamer.refreshMs = std::min(roamer.refreshMs, hold->second.remainingMs);
            }
            else {
                roamer.refreshMs = (roamer.refreshMs > ms) ? (roamer.refreshMs - ms) : 0U;
                if (roamer.refreshMs == 0U && !pending) {
                    // the home owns expiry; refresh at 80 % of expires
                    if (capable && m_holdOff.find(it->first) == m_holdOff.end()) {
                        startRefresh(actions, roamer, serving);
                    }
                    else {
                        roamer.refreshMs = ROAM_RETRY_TIME_MS;
                    }
                }
            }

            ++it;
        }
    }

    runActions(actions);

    for (const Pending& entry : failed) {
        LogWarning(LOG_P25, "P25 ROAMING, Serving Registration %s, suid = $%05X.$%03X.$%06X, txnId = %08X, FAILED",
            capable ? "timed out" : "lost with the FNE link", entry.suid.netId, entry.suid.sysId, entry.suid.unitId, entry.txnId);
        completeOutcome(entry.suid, entry.txnId, Outcome::FAILED, Profile(), entry.onAir);
    }

    for (uint32_t wuid : unanswered) {
        if (m_wuidBinding != nullptr) {
            m_wuidBinding(wuid, false, SUID(), SGID());
        }
    }

    for (const SUID& suid : forcedExpired) {
        LogWarning(LOG_P25, "P25 ROAMING, SU did not re-register after a Forced query, Serving Deregistration, suid = $%05X.$%03X.$%06X",
            suid.netId, suid.sysId, suid.unitId);
        sendServingDereg(suid);
        if (m_forcedExpiry != nullptr) {
            m_forcedExpiry(suid);
        }
    }

    for (const SUID& suid : presenceResend) {
        if (m_presenceCheck != nullptr) {
            m_presenceCheck(suid);
        }
    }

    for (const PresenceCheck& check : presenceEnded) {
        answerPresence(check.suid, check.waiters, false);
    }

    for (const SUID& suid : presenceSilent) {
        LogWarning(LOG_P25, "P25 ROAMING, SU did not answer the presence check of a Confirmed query, released, suid = $%05X.$%03X.$%06X",
            suid.netId, suid.sysId, suid.unitId);
        if (m_forcedExpiry != nullptr) {
            m_forcedExpiry(suid);
        }
    }
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Fills the serving identity and reports link capability. */

bool RoamingClient::context(RfssIdentity& serving) const
{
    // a serving identity that cannot be encoded makes the link unusable for roaming
    return m_provider != nullptr && m_provider(serving) && serving.valid();
}

/* Generates a transaction ID. */

uint32_t RoamingClient::nextTxnId()
{
    std::uniform_int_distribution<uint32_t> dist(1U, 0xFFFFFFFFU);
    return dist(m_random);
}

/* Gets the refresh period for a lifetime. */

uint32_t RoamingClient::refreshPeriodMs(uint32_t expires)
{
    if (expires == 0U) {
        return ROAM_RETRY_TIME_MS;
    }

    const uint64_t period = ((uint64_t)expires * 1000U * ROAM_REFRESH_PERCENT) / 100U;
    return (period > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (uint32_t)period;
}

/* Encodes a message and queues its send. */

void RoamingClient::queueSend(ActionList& actions, const RoamingMessage& msg) const
{
    std::vector<uint8_t> bytes;
    if (encode(msg, bytes)) {
        queueBytes(actions, msg.subFunc, bytes);
    }
}

/* Encodes a message in the version negotiated on the link. */

bool RoamingClient::encode(const RoamingMessage& msg, std::vector<uint8_t>& bytes) const
{
    RoamingMessage out = msg;
    const uint8_t version = (m_versionProvider != nullptr) ? m_versionProvider() : ROAM_VERSION;
    out.version = P25Roaming::knownVersion(version) ? version : ROAM_VERSION;

    uint8_t buffer[MSG_ROAM_MAX_LEN];
    const uint32_t length = P25Roaming::encode(out, buffer, sizeof(buffer));
    if (length == 0U) {
        LogError(LOG_P25, "P25 ROAMING, failed to encode subFunc = $%02X, txnId = %08X", msg.subFunc, msg.txnId);
        bytes.clear();
        return false;
    }

    bytes.assign(buffer, buffer + length);
    return true;
}

/* Queues the send of an encoded message. */

void RoamingClient::queueBytes(ActionList& actions, uint8_t subFunc, const std::vector<uint8_t>& bytes) const
{
    const std::function<bool(uint8_t, const uint8_t*, uint32_t)> sender = m_sender;
    actions.push_back([sender, subFunc, bytes]() {
        if (sender != nullptr) {
            sender(subFunc, bytes.data(), (uint32_t)bytes.size());
        }
    });
}

/* Encodes a Serving Registration into its transaction and queues its send. */

void RoamingClient::queueRequest(ActionList& actions, const RoamingMessage& msg, Pending& entry)
{
    if (!encode(msg, entry.bytes)) {
        return;
    }

    entry.resend.start(m_nowMs);
    queueBytes(actions, msg.subFunc, entry.bytes);
}

/* Encodes the answer to a request from the home, keeps it and queues its send. */

void RoamingClient::queueAnswer(ActionList& actions, const std::vector<uint8_t>& request, uint8_t requestSubFunc, const RoamingMessage& rsp)
{
    std::vector<uint8_t> bytes;
    if (!encode(rsp, bytes)) {
        return;
    }

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_answers.store(0U, requestSubFunc, request, rsp.subFunc, bytes.data(), (uint32_t)bytes.size(), m_nowMs);
    }

    queueBytes(actions, rsp.subFunc, bytes);
}

/* Starts a Not Confirmed refresh for a roamer. */

void RoamingClient::startRefresh(ActionList& actions, Roamer& roamer, const RfssIdentity& serving)
{
    Pending entry;
    entry.suid = roamer.suid;
    entry.txnId = nextTxnId();
    entry.onAir = false;
    roamer.refreshMs = refreshPeriodMs(roamer.profile.expires);

    RoamingMessage msg;
    msg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
    msg.txnId = entry.txnId;
    msg.suid = roamer.suid;
    msg.serving = serving;
    msg.presence = RoamPresence::NOT_CONFIRMED;
    msg.hasWuid = (m_wuidProvider != nullptr) && m_wuidProvider(roamer.suid, msg.wuid);
    LogInfoEx(LOG_P25, "P25 ROAMING, Serving Registration refresh, suid = $%05X.$%03X.$%06X, txnId = %08X", roamer.suid.netId,
        roamer.suid.sysId, roamer.suid.unitId, entry.txnId);
    queueRequest(actions, msg, entry);
    m_pending[roamer.suid.pack()] = entry;
}

/* Sends ROAM_SERVING_DEREG without changing roamer state. */

bool RoamingClient::sendServingDereg(const SUID& suid)
{
    RfssIdentity serving;
    if (!context(serving)) {
        LogWarning(LOG_P25, "P25 ROAMING, FNE link is not roaming capable, Serving Deregistration not sent, suid = $%05X.$%03X.$%06X",
            suid.netId, suid.sysId, suid.unitId);
        return false;
    }

    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_SERVING_DEREG;
        msg.txnId = nextTxnId();
        msg.suid = suid;
        msg.serving = serving;
        LogInfoEx(LOG_P25, "P25 ROAMING, Serving Deregistration to home, suid = $%05X.$%03X.$%06X, txnId = %08X", suid.netId, suid.sysId,
            suid.unitId, msg.txnId);

        // retransmitted unchanged until answered (see clock())
        DeregPending dereg;
        dereg.suid = suid;
        if (encode(msg, dereg.bytes)) {
            dereg.resend.start(m_nowMs);
            queueBytes(actions, msg.subFunc, dereg.bytes);
            m_deregs[msg.txnId] = dereg;
        }
    }

    runActions(actions);
    return true;
}

/* Delivers an outcome and updates roamer and hold-off state. */

void RoamingClient::completeOutcome(const SUID& suid, uint32_t txnId, Outcome outcome, const Profile& profile, bool onAir)
{
    const uint64_t key = suid.pack();
    if (outcome == Outcome::REJECTED) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_roamers.erase(key);
    }

    // the roamer is held before the outcome callback admits it, not after: a deregistration on the RF thread while
    //  the callback runs then finds the roamer, removes it and tells the home, and nothing re-inserts it afterwards
    if (outcome == Outcome::SUCCESS) {
        std::lock_guard<std::mutex> lock(m_mutex);
        Roamer& roamer = m_roamers[key];
        roamer.suid = suid;
        roamer.profile = profile;
        roamer.refreshMs = refreshPeriodMs(profile.expires);
    }

    bool admitted = false;
    if (m_outcome != nullptr) {
        admitted = m_outcome(suid, outcome, profile, onAir);
    }

    if (outcome == Outcome::SUCCESS) {
        if (admitted) {
            return;
        }

        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_roamers.erase(key);
        }

        // the home must not believe the SU is served here
        LogWarning(LOG_P25, "P25 ROAMING, home accepted an SU that is not admitted here, suid = $%05X.$%03X.$%06X", suid.netId, suid.sysId,
            suid.unitId);
        sendServingDereg(suid);
        return;
    }

    if (outcome == Outcome::FAILED) {
        std::lock_guard<std::mutex> lock(m_mutex);
        HoldOff hold;
        hold.remainingMs = ROAM_RETRY_TIME_MS;
        hold.txnId = txnId;

        // a failed refresh keeps the roamer and retries after RetryTime; a late success for it must not
        //  deregister an SU that is still served here, so only an SU that is not held counts as denied
        auto roamer = m_roamers.find(key);
        if (roamer != m_roamers.end()) {
            roamer->second.refreshMs = ROAM_RETRY_TIME_MS;
        }

        hold.denied = !admitted && roamer == m_roamers.end();
        m_holdOff[key] = hold;
    }
}

/* Handles ROAM_SERVING_REG_RSP or a ROAM_GEN_RSP rejecting ROAM_SERVING_REG. */

void RoamingClient::handleRegResponse(const RoamingMessage& msg, bool general)
{
    bool found = false;
    bool onAir = false;
    bool lateDereg = false;
    SUID suid = msg.suid;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto it = m_pending.begin(); it != m_pending.end(); ++it) {
            if (it->second.txnId == msg.txnId && (general || it->second.suid == msg.suid)) {
                found = true;
                suid = it->second.suid;
                onAir = it->second.onAir;
                m_pending.erase(it);
                break;
            }
        }

        if (!found && !general && msg.result == RoamResult::SUCCESS) {
            auto hold = m_holdOff.find(msg.suid.pack());
            lateDereg = (hold != m_holdOff.end() && hold->second.txnId == msg.txnId && hold->second.denied);

            // one Serving Deregistration per late success; a duplicate delivery is dropped
            if (lateDereg) {
                hold->second.denied = false;
            }
        }
    }

    if (!found) {
        if (lateDereg) {
            LogWarning(LOG_P25, "P25 ROAMING, late success after the SU was denied, Serving Deregistration, suid = $%05X.$%03X.$%06X, txnId = %08X",
                msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId);
            sendServingDereg(msg.suid);
        }
        else {
            LogWarning(LOG_P25, "P25 ROAMING, response with unknown or stale txnId = %08X, dropped", msg.txnId);
        }
        return;
    }

    Outcome outcome = Outcome::FAILED;
    Profile profile;
    profile.result = msg.result;
    if (general) {
        outcome = Outcome::REJECTED;
        profile.result = RoamResult::GEN_PROC_UNSUPPORTED;
    }
    else {
        switch (msg.result) {
        case RoamResult::SUCCESS:
            outcome = Outcome::SUCCESS;
            profile.access = msg.access;
            profile.inhibited = (msg.flags & ROAM_FLAG_RADIO_INHIBITED) != 0U;
            profile.groupCall = P25Roaming::groupCallPermission(msg.flags);
            profile.expires = msg.expires;
            profile.hasUnitProfile = msg.hasUnitProfile;
            profile.unitProfile = msg.unitProfile;
            profile.hasWuid = msg.hasWuid;
            profile.wuid = msg.wuid;
            break;
        case RoamResult::MME_SU_REG_DISALLOWED:
        case RoamResult::MME_MUST_CONFIRM_SU_PRESENCE:
        case RoamResult::GEN_PROC_UNSUPPORTED:
        case RoamResult::MME_SU_UNKNOWN:
        case RoamResult::MME_SU_AUTHEN_REQUIRED:
            outcome = Outcome::REJECTED;
            break;
        case RoamResult::DVM_RETRY_LATER:
            // The FNE cannot assign a new system WUID yet (its start-up hold-off) and did not ask the home. An SU waiting
            //  on air restarts its request on its own timer (TIA-102.AABD-B 6.4.1.2(d)), which must reach the FNE again,
            //  so nothing is held off; the FNE never answers a refresh this way, which is then treated as FAILED.
            if (onAir) {
                LogInfoEx(LOG_P25, "P25 ROAMING, FNE asks to retry later (start-up WUID hold-off), SU left to retry, suid = $%05X.$%03X.$%06X, txnId = %08X",
                    suid.netId, suid.sysId, suid.unitId, msg.txnId);
                outcome = Outcome::RETRY_LATER;
            }
            else {
                LogWarning(LOG_P25, "P25 ROAMING, FNE asks to retry later for a request the SU did not cause, treated as FAILED, suid = $%05X.$%03X.$%06X",
                    suid.netId, suid.sysId, suid.unitId);
                outcome = Outcome::FAILED;
            }
            break;
        default:
            // an unknown result code is treated as FAILED
            LogWarning(LOG_P25, "P25 ROAMING, unknown result $%02X, treated as FAILED, suid = $%05X.$%03X.$%06X", msg.result, suid.netId,
                suid.sysId, suid.unitId);
            outcome = Outcome::FAILED;
            break;
        }
    }

    completeOutcome(suid, msg.txnId, outcome, profile, onAir);
}

/* Handles ROAM_HOME_DEREG. */

void RoamingClient::handleHomeDereg(const RoamingMessage& msg, const std::vector<uint8_t>& request)
{
    // forget first so the release sends no Serving Deregistration
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        found = m_roamers.erase(msg.suid.pack()) > 0U;
        m_pending.erase(msg.suid.pack());
    }

    // Not Found only when neither the client nor the host holds a record of the SUID
    if (m_homeDereg != nullptr && m_homeDereg(msg.suid, msg.qualifier)) {
        found = true;
    }

    LogInfoEx(LOG_P25, "P25 ROAMING, Home Deregistration (%s), suid = $%05X.$%03X.$%06X, txnId = %08X, %s",
        (msg.qualifier == RoamQualifier::NON_ROAMED) ? "Non-Roamed" : "Roamed", msg.suid.netId, msg.suid.sysId, msg.suid.unitId,
        msg.txnId, found ? "released" : "not found");

    // answered success whether or not the SU was present (BACA 5.5.5(2b), (3)), so a retransmission that arrives
    //  after the release gets the answer the first copy got
    RoamingMessage rsp;
    rsp.subFunc = NET_SUBFUNC::ROAM_HOME_DEREG_RSP;
    rsp.txnId = msg.txnId;
    rsp.suid = msg.suid;
    rsp.result = RoamResult::SUCCESS;

    ActionList actions;
    queueAnswer(actions, request, msg.subFunc, rsp);
    runActions(actions);
}

/* Handles ROAM_QUERY. */

void RoamingClient::handleQuery(const RoamingMessage& msg, const std::vector<uint8_t>& request)
{
    const uint64_t key = msg.suid.pack();
    bool held = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        held = m_roamers.find(key) != m_roamers.end();
    }

    RoamingMessage rsp;
    rsp.subFunc = NET_SUBFUNC::ROAM_QUERY_RSP;
    rsp.txnId = msg.txnId;
    rsp.suid = msg.suid;

    switch (msg.queryType) {
    case RoamQueryType::NORMAL_HOME:
        rsp.result = held ? RoamResult::SUCCESS : RoamResult::MME_SU_UNKNOWN;
        rsp.interested = held ? 1U : 0U;
        break;
    case RoamQueryType::FORCED:
        {
            // the SU is commanded to re-register; no answer within roamingHomeTimeout ends its registration
            if (held && m_regCmd != nullptr && m_regCmd(msg.suid)) {
                std::lock_guard<std::mutex> lock(m_mutex);
                auto roamer = m_roamers.find(key);
                if (roamer != m_roamers.end()) {
                    roamer->second.forcedMs = m_homeTimeoutMs;
                }
                rsp.result = RoamResult::SUCCESS;
                rsp.interested = 1U;
            }
            else {
                rsp.result = RoamResult::MME_SU_UNKNOWN;
                rsp.interested = 0U;
            }
        }
        break;
    case RoamQueryType::CONFIRMED:
        {
            // The serving side determines actively whether it still needs the SU and tells the home at once that it
            //  is doing so (TIA-102.BACA-B 5.5.3(2)(b)(ii)): an SU held here is sent a Radio Check (TIA-102.AABD-B
            //  13.2), which an inhibited SU answers as well (13.3.2), and the final answer follows when the check
            //  ends. Another query for an SU already under check waits on the same check; nothing more is aired.
            if (!held) {
                rsp.result = RoamResult::MME_SU_UNKNOWN;
                rsp.interested = 0U;
                break;
            }

            PresenceWaiter waiter;
            waiter.txnId = msg.txnId;
            waiter.request = request;

            bool checking = false;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                auto check = m_presence.find(key);
                if (check != m_presence.end()) {
                    check->second.waiters.push_back(waiter);
                    checking = true;
                }
            }

            if (!checking && m_presenceCheck != nullptr && m_presenceCheck(msg.suid)) {
                PresenceCheck check;
                check.suid = msg.suid;
                check.sends = 1U;
                check.waiters.push_back(waiter);

                std::lock_guard<std::mutex> lock(m_mutex);
                m_presence[key] = check;
                checking = true;
            }

            if (checking) {
                LogInfoEx(LOG_P25, "P25 ROAMING, Confirmed query, suid = $%05X.$%03X.$%06X, txnId = %08X, checking presence on air",
                    msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId);
                rsp.result = RoamResult::MME_PROCESSING_HOME_QUERY;
                rsp.interested = ROAM_INTERESTED;
            }
            else {
                // nothing can be aired to the SU here (no WUID, or not a control channel): the registration held answers
                LogWarning(LOG_P25, "P25 ROAMING, Confirmed query, suid = $%05X.$%03X.$%06X, txnId = %08X, presence cannot be checked on air, answered from the registration held",
                    msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId);
                rsp.result = RoamResult::SUCCESS;
                rsp.interested = ROAM_INTERESTED;
            }
        }
        break;
    default:
        // a Serving query is optional and answered unsupported
        rsp.result = RoamResult::GEN_PROC_UNSUPPORTED;
        rsp.interested = 0U;
        break;
    }

    ActionList actions;
    queueAnswer(actions, request, msg.subFunc, rsp);
    runActions(actions);
}

/* Answers every Confirmed query waiting on a presence check. */

void RoamingClient::answerPresence(const SUID& suid, const std::vector<PresenceWaiter>& waiters, bool present)
{
    ActionList actions;
    for (const PresenceWaiter& waiter : waiters) {
        RoamingMessage rsp;
        rsp.subFunc = NET_SUBFUNC::ROAM_QUERY_RSP;
        rsp.txnId = waiter.txnId;
        rsp.suid = suid;
        rsp.result = present ? RoamResult::SUCCESS : RoamResult::MME_SU_UNKNOWN;
        rsp.interested = present ? ROAM_INTERESTED : 0U;

        LogInfoEx(LOG_P25, "P25 ROAMING, Confirmed query answered, suid = $%05X.$%03X.$%06X, txnId = %08X, result = $%02X", suid.netId, suid.sysId,
            suid.unitId, waiter.txnId, rsp.result);

        // the final answer replaces the provisional one kept for a retransmission of the query
        queueAnswer(actions, waiter.request, NET_SUBFUNC::ROAM_QUERY, rsp);
    }

    runActions(actions);
}

/* Handles ROAM_HOST_WUID_QUERY_RSP or a ROAM_GEN_RSP rejecting ROAM_HOST_WUID_QUERY. */

void RoamingClient::handleWuidResponse(const RoamingMessage& msg)
{
    uint32_t wuid = 0U;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // a general response names no WUID; either answer must match the open query's transaction
        for (auto it = m_wuidQueries.begin(); it != m_wuidQueries.end(); ++it) {
            if (it->second.txnId == msg.txnId && (msg.subFunc == NET_SUBFUNC::ROAM_GEN_RSP || it->first == msg.wuid)) {
                wuid = it->first;
                m_wuidQueries.erase(it);
                break;
            }
        }
    }

    if (wuid == 0U) {
        LogWarning(LOG_P25, "P25 ROAMING, WUID binding answer matches no open query, subFunc = $%02X, txnId = %08X, dropped", msg.subFunc,
            msg.txnId);
        return;
    }

    const bool bound = msg.subFunc == NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP && msg.result == RoamResult::SUCCESS;
    LogInfoEx(LOG_P25, "P25 ROAMING, WUID binding answer, wuid = %u, txnId = %08X, result = $%02X, %s", wuid, msg.txnId, msg.result,
        bound ? "bound" : "not bound");
    if (m_wuidBinding != nullptr) {
        m_wuidBinding(wuid, bound, bound ? msg.suid : SUID(), bound ? msg.sgid : SGID());
    }
}
