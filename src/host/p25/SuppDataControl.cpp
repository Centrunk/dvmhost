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
#include "common/p25/acl/AccessControl.h"
#include "common/p25/lc/tsbk/TSBKFactory.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/RTPFNEHeader.h"
#include "common/Log.h"
#include "p25/SuppDataControl.h"
#include "p25/packet/ControlSignaling.h"
#include "p25/lookups/P25AffiliationLookup.h"
#include "p25/RoamingClient.h"
#include "p25/RoamingGroupClient.h"
#include "p25/Control.h"
#include "HostMain.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::lc::tsbk;
using namespace p25::packet;
using namespace network;
using namespace network::roaming;

#include <algorithm>
#include <cassert>
#include <chrono>

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

/** @brief Time a calling serving host waits for the FNE's SD_RSP before it fails the request, in milliseconds;
 *  longer than the FNE's SD_End2End_Timeout, which always answers first while the link is up. */
const uint32_t SD_REQUEST_TIMEOUT_MS = ROAM_SD_END2END_TIMEOUT_MS + 1200U;
/** @brief Time a destination serving host waits for the destination SU's acknowledgement before it answers
 *  SDE_UNSUCCESSFUL_FWD, in milliseconds; below the FNE's local timeout so the answer reaches it first. */
const uint32_t SD_DELIVERY_TIMEOUT_MS = ROAM_SD_LOCAL_TIMEOUT_MS - 500U;
/** @brief Interval at which an unacknowledged delivery is aired again, in milliseconds (signaling reliability). */
const uint32_t SD_DELIVERY_REPEAT_MS = 1000U;
/** @brief Time an answered delivery is kept to answer a repeated request, in milliseconds. */
const uint32_t SD_DELIVERY_LINGER_MS = ROAM_SD_LINGER_MS;
/** @brief Time the tag of a group request this host sent is kept to recognize the request coming back, in
 *  milliseconds; covers the longest FNE relay guard. */
const uint32_t SD_OWN_TAG_MS = ROAM_SD_GUARD_MS;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a request record. */

SuppDataControl::Request::Request() :
    txnId(0U),
    tagSeq(0U),
    function(0U),
    lco(0U),
    group(false),
    groupId(0U),
    source(),
    dest(),
    elapsedMs(0U),
    bytes(),
    resend(),
    operatorRequest(false)
{
    /* stub */
}

/* Initializes a delivery record. */

SuppDataControl::Delivery::Delivery() :
    req(),
    srcAddress(0U),
    dstAddress(0U),
    extended(false),
    srcIdentity(),
    dstIdentity(),
    answered(false),
    answer(),
    elapsedMs(0U),
    repeatMs(0U),
    local(false)
{
    /* stub */
}

/* Initializes a new instance of the SuppDataControl class. */

SuppDataControl::SuppDataControl(Control* p25) :
    m_p25(p25),
    m_requests(),
    m_deliveries(),
    m_pendingUninhibits(),
    m_pendingOwnUninhibits(),
    m_ownTags(),
    m_nextTxnId(0U),
    m_nextTagSeq(0U),
    m_mutex()
{
    assert(p25 != nullptr);

    // tags must not repeat across restarts, and hosts sharing one RFSS identity each count their own
    const uint32_t seed = (uint32_t)std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    m_nextTxnId = seed;
    m_nextTagSeq = seed ^ 0x5A5A0000U;
}

/* Processes an inbound TSBK from RF before the local service path. */

bool SuppDataControl::processRF(lc::TSBK* tsbk, uint32_t srcId, uint32_t dstId)
{
    assert(tsbk != nullptr);

    // supplementary data with other systems is served by a control channel only
    if (!m_p25->m_enableControl) {
        return false;
    }

    switch (tsbk->getLCO()) {
    case TSBKO::IOSP_ACK_RSP:
    case TSBKO::ISP_STS_Q_RSP:
    case TSBKO::IOSP_EXT_FNCT:
    {
        ActionList actions;
        bool handled = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            handled = processAcknowledgement(actions, tsbk);
        }

        runActions(actions);

        if (handled) {
            return true;
        }

        // the local path takes only the abbreviated status query response; an extended response that answers a unit
        //  of another system and matches no delivery is not forwarded either
        if (dynamic_cast<lc::AMBT*>(tsbk) != nullptr) {
            const bool otherSystem = m_p25->m_allowRoaming &&
                (tsbk->getNetId() != m_p25->m_siteData.netId() || tsbk->getSysId() != m_p25->m_siteData.sysId());
            if (tsbk->getLCO() == TSBKO::ISP_STS_Q_RSP || otherSystem) {
                LogWarning(LOG_RF, P25_TSDU_STR ", %s, extended response matches no delivery, not forwarded, srcId = %u, dstId = %u",
                    tsbk->toString(true).c_str(), srcId, dstId);
                return true;
            }
        }

        return false;
    }

    case TSBKO::IOSP_CALL_ALRT:
    case TSBKO::IOSP_MSG_UPDT:
    case TSBKO::IOSP_STS_UPDT:
    case TSBKO::IOSP_RAD_MON:
        return processUnitRequest(tsbk, srcId, dstId);

    case TSBKO::ISP_EMERG_ALRM_REQ:
        return processGroupRequest(tsbk, srcId, dstId & 0xFFFFU, SuppDataFunction::EMERG_ALARM);

    case TSBKO::ISP_CAN_SRV_REQ:
    {
        // only a well formed emergency alarm cancellation (as the local path checks it) or group emergency cancellation
        //  (TIA-102.AABD-B 11.3.4.1: service type group voice, emergency bit set) names its group
        const uint32_t additionalInfo = tsbk->getDstId();
        if (!tsbk->getAIV() || tsbk->getResponse() != 0U || (additionalInfo & 0x800000U) == 0U) {
            return false;
        }

        if (tsbk->getService() == TSBKO::ISP_EMERG_ALRM_REQ) {
            return processGroupRequest(tsbk, srcId, additionalInfo & 0xFFFFU, SuppDataFunction::EMERG_ALARM_CANCEL);
        }

        if (tsbk->getService() == TSBKO::IOSP_GRP_VCH) {
            return processGroupRequest(tsbk, srcId, additionalInfo & 0xFFFFU, SuppDataFunction::GROUP_EMERG_CANCEL);
        }

        return false;
    }

    default:
        return false;
    }
}

/* Processes a supplementary data message received from the FNE. */

void SuppDataControl::processNetwork(uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    if (data == nullptr || length == 0U) {
        return;
    }

    // a version this build does not implement: a request is answered GEN_PROC_UNSUPPORTED, a response is dropped
    if (!P25Roaming::knownVersion(data[0U])) {
        uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
        const uint32_t len = P25Roaming::encodeVersionReject(subFunc, data, length, buffer, sizeof(buffer));
        if (len > 0U) {
            LogWarning(LOG_NET, "P25 ROAMING SD, unsupported version = %u, subFunc = $%02X, answered GEN_PROC_UNSUPPORTED", (uint32_t)data[0U], subFunc);
            if (m_p25->m_network != nullptr) {
                m_p25->m_network->writeRoaming(NET_SUBFUNC::ROAM_GEN_RSP, buffer, len);
            }
        }
        else {
            LogWarning(LOG_NET, "P25 ROAMING SD, unsupported version = %u, subFunc = $%02X, len = %u, dropped", (uint32_t)data[0U], subFunc, length);
        }

        return;
    }

    // a general response rejecting a request this host sent
    if (subFunc == NET_SUBFUNC::ROAM_GEN_RSP) {
        RoamingMessage gen;
        if (P25Roaming::decode(subFunc, data, length, gen) != RoamDecode::OK) {
            LogWarning(LOG_NET, "P25 ROAMING SD, malformed general response, dropped");
            return;
        }

        Request rejected;
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto it = std::find_if(m_requests.begin(), m_requests.end(), [&](const Request& req) { return req.txnId == gen.txnId; });
            found = gen.rejectedSubFunc == NET_SUBFUNC::ROAM_SD_REQ && it != m_requests.end();
            if (found) {
                rejected = *it;
                m_requests.erase(it);
            }
        }

        if (!found) {
            LogWarning(LOG_NET, "P25 ROAMING SD, general response rejecting subFunc = $%02X, txnId = %08X, ignored", gen.rejectedSubFunc,
                gen.txnId);
            return;
        }

        LogWarning(LOG_NET, "P25 ROAMING SD, request rejected by the FNE, %s, txnId = %08X", P25RoamingSuppData::functionName(rejected.function),
            rejected.txnId);
        airResult(rejected, SuppDataResult::SDE_REQUEST_UNKNOWN);
        return;
    }

    SuppDataMessage msg;
    const RoamDecode::E status = P25RoamingSuppData::decode(subFunc, data, length, msg);
    if (status != RoamDecode::OK) {
        LogWarning(LOG_NET, "P25 ROAMING SD, malformed or unsupported subFunc = $%02X, len = %u, status = %u, dropped", subFunc, length,
            (uint32_t)status);
        return;
    }

    switch (subFunc) {
    case NET_SUBFUNC::ROAM_SD_REQ:
        handleDelivery(msg);
        break;
    case NET_SUBFUNC::ROAM_SD_RSP:
        handleResponse(msg);
        break;
    case NET_SUBFUNC::ROAM_SD_SRSP:
        handleSecondary(msg);
        break;
    default:
        // Group SD interest registration runs between FNEs only
        LogWarning(LOG_NET, "P25 ROAMING SD, subFunc = $%02X not taken by a host, dropped", subFunc);
        break;
    }
}

/* Updates the request and delivery timers by the passed number of milliseconds. */

void SuppDataControl::clock(uint32_t ms)
{
    // a pending uninhibit is kept only for a roamer still registered here; the registration lookups take other locks,
    //  so they are made before the mutex is taken
    std::vector<SUID> gone;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const Delivery& pending : m_pendingUninhibits) {
            gone.push_back(pending.req.destUnit);
        }
    }

    for (auto it = gone.begin(); it != gone.end(); ) {
        UnitParty dest;
        const bool here = m_p25->homeUnitParty(*it, dest) && dest.address != 0U && m_p25->m_affiliations->isUnitReg(dest.address);
        it = here ? gone.erase(it) : std::next(it);
    }

    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const SUID& suid : gone) {
            endPendingUninhibit(suid);
        }

        // the FNE answers every request; no answer means the link failed under it, or every copy was lost: the request
        //  is retransmitted unchanged until answered (the non-INVITE rule BACA invokes), within the request time
        for (auto it = m_requests.begin(); it != m_requests.end(); ) {
            it->elapsedMs += ms;
            if (it->elapsedMs < SD_REQUEST_TIMEOUT_MS) {
                if (!it->bytes.empty() && it->resend.due(it->elapsedMs)) {
                    const std::vector<uint8_t> bytes = it->bytes;
                    actions.push_back([this, bytes]() { sendBytes(NET_SUBFUNC::ROAM_SD_REQ, bytes); });
                }
                ++it;
                continue;
            }

            LogWarning(LOG_NET, "P25 ROAMING SD, no response from the FNE, %s, txnId = %08X, srcId = %u", P25RoamingSuppData::functionName(it->function),
                it->txnId, it->source.address);
            const Request req = *it;
            actions.push_back([this, req]() { airResult(req, SuppDataResult::SDE_DOWNSTREAM_TIMEOUT); });
            it = m_requests.erase(it);
        }

        for (auto it = m_deliveries.begin(); it != m_deliveries.end(); ) {
            it->elapsedMs += ms;
            if (it->answered) {
                it = (it->elapsedMs >= SD_DELIVERY_LINGER_MS) ? m_deliveries.erase(it) : std::next(it);
                continue;
            }

            // the destination SU did not answer (BACD 5.4.4 local timeout)
            if (it->elapsedMs >= SD_DELIVERY_TIMEOUT_MS) {
                LogWarning(LOG_RF, "P25 ROAMING SD, no acknowledgement from the destination unit, %s, dstId = %u",
                    P25RoamingSuppData::functionName(it->req.function), it->dstAddress);
                answerDelivery(actions, *it, SuppDataResult::SDE_UNSUCCESSFUL_FWD);

                // An uninhibit without a response stays pending until the unit next makes its presence known, and the
                //  unit is a normal unit meanwhile (TIA-102.AABD-B 13.4, 13.4.1), as its home reports it; one aired again
                //  here that is not answered stays pending as it was. An own unit's uninhibit is held by its address.
                //  An inhibit delivered after it replaces it.
                const bool roamer = it->req.destUnit.netId != m_p25->m_siteData.netId() || it->req.destUnit.sysId != m_p25->m_siteData.sysId();
                const SUID unit = it->req.destUnit;
                const uint32_t age = it->elapsedMs;
                const bool inhibitedSince = std::any_of(m_deliveries.begin(), m_deliveries.end(), [&](const Delivery& other) {
                    return other.req.function == SuppDataFunction::RADIO_INHIBIT && other.req.destUnit == unit && other.elapsedMs < age;
                });
                if (it->req.function == SuppDataFunction::RADIO_UNINHIBIT && !it->local && !roamer && !inhibitedSince) {
                    // an own unit's uninhibit is held pending by its address, and aired again at its next registration
                    //  or affiliation
                    holdOwnUninhibit(it->dstAddress);
                }
                else if (it->req.function == SuppDataFunction::RADIO_UNINHIBIT && !it->local && roamer && !inhibitedSince) {
                    endPendingUninhibit(it->req.destUnit);
                    Delivery pending = *it;
                    pending.local = true;
                    pending.answered = false;
                    m_pendingUninhibits.push_back(pending);

                    LogInfoEx(LOG_RF, "P25 ROAMING SD, %s pending until the unit's next affiliation or location registration here, dstId = %u",
                        P25RoamingSuppData::functionName(it->req.function), it->dstAddress);
                    if (m_p25->m_roamingClient != nullptr) {
                        const SUID roamer = it->req.destUnit;
                        actions.push_back([this, roamer]() { m_p25->m_roamingClient->setRoamerInhibited(roamer, false); });
                    }
                }

                ++it;
                continue;
            }

            it->repeatMs += ms;
            if (it->repeatMs >= SD_DELIVERY_REPEAT_MS) {
                it->repeatMs = 0U;
                const Delivery delivery = *it;
                actions.push_back([this, delivery]() { airDelivery(delivery); });
            }

            ++it;
        }

        for (auto it = m_ownTags.begin(); it != m_ownTags.end(); ) {
            it->elapsedMs += ms;
            it = (it->elapsedMs >= SD_OWN_TAG_MS) ? m_ownTags.erase(it) : std::next(it);
        }
    }

    runActions(actions);
}

/* Forgets every request and delivery without signaling. */

void SuppDataControl::reset()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_requests.clear();
    // a delivery the site itself started (a restarted Radio Uninhibit) needs no network link, keep it
    m_deliveries.erase(std::remove_if(m_deliveries.begin(), m_deliveries.end(),
        [](const Delivery& delivery) { return !delivery.local; }), m_deliveries.end());
    m_ownTags.clear();
}

/* Starts a pending Radio Uninhibit again when a roamer registered here makes its presence known. */

void SuppDataControl::restartUninhibit(const SUID& suid)
{
    // the roamer's address here is looked up before the mutex is taken; it may have moved to another WUID since
    UnitParty dest;
    if (!m_p25->homeUnitParty(suid, dest) || dest.address == 0U || !m_p25->m_affiliations->isUnitReg(dest.address)) {
        return;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    auto pending = std::find_if(m_pendingUninhibits.begin(), m_pendingUninhibits.end(),
        [&](const Delivery& delivery) { return delivery.req.destUnit == suid; });
    if (pending == m_pendingUninhibits.end()) {
        return;
    }

    // one uninhibit of the unit on air at a time, whether the home's or this host's
    const bool onAir = std::any_of(m_deliveries.begin(), m_deliveries.end(), [&](const Delivery& delivery) {
        return !delivery.answered && delivery.req.function == SuppDataFunction::RADIO_UNINHIBIT && delivery.req.destUnit == suid;
    });
    if (onAir) {
        return;
    }

    LogInfoEx(LOG_RF, "P25 ROAMING SD, pending %s started again, unit present, suid = $%05X.$%03X.$%06X, dstId = %u",
        P25RoamingSuppData::functionName(pending->req.function), suid.netId, suid.sysId, suid.unitId, dest.address);

    // first aired at the next repeat, so that it follows the answer to the request that made the unit present
    Delivery delivery = *pending;
    delivery.dstAddress = dest.address;
    delivery.dstIdentity = dest.suid;
    delivery.answered = false;
    delivery.elapsedMs = 0U;
    delivery.repeatMs = 0U;
    m_deliveries.push_back(delivery);
}

/* Records a Radio Inhibit or Radio Uninhibit this host aired to one of its own units. */

void SuppDataControl::ownInhibitAired(bool uninhibit, uint32_t address)
{
    // only a control channel host sees its units make their presence known; a roamer's WUID is a roamer's, whose inhibit
    //  belongs to its home
    if (!m_p25->m_enableControl || address == 0U || address >= WUID_FNE || m_p25->isRoamingWuid(address)) {
        return;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    if (uninhibit) {
        holdOwnUninhibit(address);
        return;
    }

    // an inhibit replaces the uninhibit still pending (TIA-102.AABD-B 13.3.1)
    const SUID unit = { m_p25->m_siteData.netId(), m_p25->m_siteData.sysId(), address };
    endPendingUninhibit(unit);
}

/* Ends the pending Radio Uninhibit of an own unit because the unit acknowledged it. */

void SuppDataControl::ownUninhibitAcknowledged(uint32_t address)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_pendingOwnUninhibits.empty()) {
        return;
    }

    const SUID unit = { m_p25->m_siteData.netId(), m_p25->m_siteData.sysId(), address };
    endPendingUninhibit(unit);
}

/* Airs a pending Radio Uninhibit of an own unit again when the unit makes its presence known. */

void SuppDataControl::restartOwnUninhibit(uint32_t address)
{
    // the registration lookup takes another lock, so it is made before the mutex is taken
    if (!m_p25->m_enableControl || !m_p25->m_affiliations->isUnitReg(address)) {
        return;
    }

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (std::find(m_pendingOwnUninhibits.begin(), m_pendingOwnUninhibits.end(), address) == m_pendingOwnUninhibits.end()) {
            return;
        }
    }

    LogInfoEx(LOG_RF, "P25 SD, pending Radio Uninhibit started again, unit present, dstId = %u", address);

    // aired as the first uninhibit was, from the FNE address; the unit's acknowledgement ends the pending state
    m_p25->m_control->writeRF_TSDU_Ext_Func(ExtendedFunctions::UNINHIBIT, WUID_FNE, address, true);
}

/* Sends an operator's Radio Inhibit or Radio Uninhibit of a roamer registered here through the roamer's home. */

bool SuppDataControl::startOperatorInhibit(uint8_t function, const UnitParty& target)
{
    if (function != SuppDataFunction::RADIO_INHIBIT && function != SuppDataFunction::RADIO_UNINHIBIT) {
        return false;
    }

    const bool roamer = target.suid.netId != m_p25->m_siteData.netId() || target.suid.sysId != m_p25->m_siteData.sysId();
    if (!m_p25->m_enableControl || !roamer || target.address == 0U || !m_p25->m_affiliations->isUnitReg(target.address)) {
        LogWarning(LOG_RF, "P25 ROAMING SD, operator %s not sent, target is not a roaming unit registered here, dstId = %u",
            P25RoamingSuppData::functionName(function), target.address);
        return false;
    }

    // the command goes to the roamer's home, which decides on it (BACD 5.4.3(2)); it is never aired here on its own,
    //  which would pass by the home's permission and record
    if (!negotiated()) {
        LogWarning(LOG_RF, "P25 ROAMING SD, operator %s not sent, roaming not negotiated with the FNE, dstId = %u",
            P25RoamingSuppData::functionName(function), target.address);
        return false;
    }

    // An operator is an administrator, a console with an SUID (BACD 2.1.1.11, 2.1.1.12): the request names this
    //  system's General FNE address as its source (BACD 2.1.1 item 3), and the roamer by its home identity. No unit
    //  requested it on air, so nothing is acknowledged or denied on air for the request itself; the home's delivery
    //  airs the command to the roamer here.
    UnitParty source;
    source.suid.netId = m_p25->m_siteData.netId();
    source.suid.sysId = m_p25->m_siteData.sysId();
    source.suid.unitId = WUID_FNE;
    source.address = WUID_FNE;

    SuppDataMessage msg;
    msg.function = function;
    msg.groupDest = false;
    msg.source = source.suid;
    msg.destUnit = target.suid;

    LogInfoEx(LOG_RF, "P25 ROAMING SD, operator %s of a roaming unit, sent to its home, suid = $%05X.$%03X.$%06X, dstId = %u",
        P25RoamingSuppData::functionName(function), target.suid.netId, target.suid.sysId, target.suid.unitId, target.address);
    return sendRequest(msg, TSBKO::IOSP_EXT_FNCT, source, target, 0U, false, true);
}

/* Gets the number of requests waiting for the FNE's response. */

size_t SuppDataControl::requestCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_requests.size();
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Tests whether the FNE link negotiated P25 roaming. */

bool SuppDataControl::negotiated() const
{
    return m_p25->m_network != nullptr && m_p25->m_network->isP25RoamingActive();
}

/* Allocates a nonzero identifier from a counter. */

uint32_t SuppDataControl::allocate(uint32_t& counter)
{
    counter++;
    if (counter == 0U) {
        counter++;
    }

    return counter;
}

/* Encodes and sends an SD_REQ or SD_RSP to the FNE. */

bool SuppDataControl::send(const SuppDataMessage& msg)
{
    std::vector<uint8_t> bytes;
    return encode(msg, bytes) && sendBytes(msg.subFunc, bytes);
}

/* Encodes an SD_REQ or SD_RSP in the version negotiated on the link. */

bool SuppDataControl::encode(const SuppDataMessage& msg, std::vector<uint8_t>& bytes) const
{
    SuppDataMessage out = msg;
    out.version = m_p25->roamingVersion();

    uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
    const uint32_t len = P25RoamingSuppData::encode(out, buffer, MSG_ROAM_SD_MAX_LEN);
    if (len == 0U) {
        LogError(LOG_NET, "P25 ROAMING SD, subFunc = $%02X could not be encoded, %s, txnId = %08X", msg.subFunc,
            P25RoamingSuppData::functionName(msg.function), msg.txnId);
        bytes.clear();
        return false;
    }

    bytes.assign(buffer, buffer + len);
    return true;
}

/* Sends an encoded message to the FNE. */

bool SuppDataControl::sendBytes(uint8_t subFunc, const std::vector<uint8_t>& bytes)
{
    if (m_p25->m_network == nullptr || bytes.empty()) {
        return false;
    }

    return m_p25->m_network->writeRoaming((NET_SUBFUNC::ENUM)subFunc, bytes.data(), (uint32_t)bytes.size());
}

/* Queues an SD_REQ or SD_RSP to be sent once the mutex is released. */

void SuppDataControl::queueSend(ActionList& actions, const SuppDataMessage& msg)
{
    actions.push_back([this, msg]() { send(msg); });
}

/* Handles a unit-addressed supplementary data request from RF. */

bool SuppDataControl::processUnitRequest(lc::TSBK* tsbk, uint32_t srcId, uint32_t dstId)
{
    const uint8_t lco = tsbk->getLCO();

    // an unknown or unregistered roamer is commanded to register by the local path
    UnitParty source;
    if (!m_p25->airUnitParty(srcId, source) || (source.wuid && !m_p25->m_affiliations->isUnitReg(srcId))) {
        return false;
    }

    // an abbreviated request names the target by its address here; an extended request by its full identity
    UnitParty dest;
    bool destKnown = false;
    if (dynamic_cast<lc::AMBT*>(tsbk) != nullptr) {
        SUID target;
        target.netId = tsbk->getNetId();
        target.sysId = tsbk->getSysId();
        target.unitId = dstId;
        destKnown = m_p25->homeUnitParty(target, dest);
    }
    else {
        destKnown = m_p25->airUnitParty(dstId, dest);
    }

    // supplementary data between own units keeps the local path
    if (!destKnown || (!source.wuid && !source.foreign && !dest.wuid && !dest.foreign)) {
        return false;
    }

    // the site RID ACL lists units of this system only; the calling serving holds the source's registration
    if (!source.wuid && !source.foreign) {
        if (!acl::AccessControl::validateSrcId(srcId)) {
            LogWarning(LOG_RF, "P25 ROAMING SD, request denied, RID rejection, lco = $%02X, srcId = %u", lco, srcId);
            deny(srcId, 0U, ReasonCode::DENY_REQ_UNIT_NOT_VALID, lco);
            return true;
        }

        if (!m_p25->m_affiliations->isUnitReg(srcId)) {
            LogWarning(LOG_RF, "P25 ROAMING SD, request denied, RID not registered, lco = $%02X, srcId = %u", lco, srcId);
            deny(srcId, 0U, ReasonCode::DENY_REQ_UNIT_NOT_AUTH, lco);
            m_p25->m_control->writeRF_TSDU_U_Reg_Cmd(srcId);
            return true;
        }
    }

    if ((!dest.wuid && !dest.foreign && !acl::AccessControl::validateSrcId(dest.address)) || dest.suid == source.suid) {
        LogWarning(LOG_RF, "P25 ROAMING SD, request denied, target not valid, lco = $%02X, srcId = %u, dstId = %u", lco, srcId, dstId);
        deny(srcId, 0U, ReasonCode::DENY_TGT_UNIT_NOT_VALID, lco);
        return true;
    }

    // supplementary data with another system needs the FNE to have negotiated roaming on this link; the request is
    //  never served as a local-only action
    if (!negotiated()) {
        LogWarning(LOG_RF, "P25 ROAMING SD, request with a roaming or foreign unit, roaming not negotiated with the FNE, lco = $%02X, srcId = %u",
            lco, srcId);
        deny(srcId, 0U, ReasonCode::DENY_SYS_UNSUPPORTED_SVC, lco);
        return true;
    }

    if (!checkSource(source, lco, false, 0U)) {
        return true;
    }

    SuppDataMessage msg;
    switch (lco) {
    case TSBKO::IOSP_CALL_ALRT:
        msg.function = SuppDataFunction::CALL_ALERT;
        break;
    case TSBKO::IOSP_MSG_UPDT:
    {
        uint16_t message = 0U;
        if (IOSP_MSG_UPDT* abbrev = dynamic_cast<IOSP_MSG_UPDT*>(tsbk)) {
            message = abbrev->getMessage();
        }
        else if (MBT_IOSP_MSG_UPDT* ext = dynamic_cast<MBT_IOSP_MSG_UPDT*>(tsbk)) {
            message = ext->getMessage();
        }

        // the 16-bit message code (BACD 3.9.6 Table 9)
        msg.function = SuppDataFunction::SHORT_MESSAGE;
        msg.paramLen = 2U;
        SET_UINT16(message, msg.params, 0U);
        break;
    }
    case TSBKO::IOSP_STS_UPDT:
    {
        uint16_t status = 0U;
        if (IOSP_STS_UPDT* abbrev = dynamic_cast<IOSP_STS_UPDT*>(tsbk)) {
            status = abbrev->getStatus();
        }
        else if (MBT_IOSP_STS_UPDT* ext = dynamic_cast<MBT_IOSP_STS_UPDT*>(tsbk)) {
            status = ext->getStatus();
        }

        // user status (upper octet) and unit status (lower octet), as the air interface carries them
        msg.function = SuppDataFunction::STATUS_UPDATE;
        msg.paramLen = 2U;
        SET_UINT16(status, msg.params, 0U);
        break;
    }
    case TSBKO::IOSP_RAD_MON:
    {
        IOSP_RAD_MON* iosp = dynamic_cast<IOSP_RAD_MON*>(tsbk);
        if (iosp == nullptr) {
            return false;
        }

        // the basic one-octet form: TX multiplier in the least significant bits (BACD 3.9.6 Table 9)
        msg.function = SuppDataFunction::RADIO_UNIT_MONITOR;
        msg.paramLen = 1U;
        msg.params[0U] = iosp->getTxMult() & 0x03U;
        break;
    }
    default:
        return false;
    }

    msg.groupDest = false;
    msg.source = source.suid;
    msg.destUnit = dest.suid;
    sendRequest(msg, lco, source, dest, 0U);
    return true;
}

/* Handles a group-addressed supplementary data request from RF. */

bool SuppDataControl::processGroupRequest(lc::TSBK* tsbk, uint32_t srcId, uint32_t groupId, uint8_t function)
{
    // an unknown or unregistered unit is handled (commanded to register, or denied) by the local path
    UnitParty source;
    if (!m_p25->airUnitParty(srcId, source) || !m_p25->m_affiliations->isUnitReg(srcId) || groupId == 0U) {
        return false;
    }

    // the group a unit is accepted on through the FNE is homed in another system; any other talkgroup is this
    //  system's
    SGID dest;
    uint8_t status = 0U;
    GroupServiceProfile profile;
    const bool foreignGroup = m_p25->m_roamingGroupClient->acceptedGroup(srcId, groupId, dest, status, profile);
    if (!foreignGroup) {
        dest.netId = m_p25->m_siteData.netId();
        dest.sysId = m_p25->m_siteData.sysId();
        dest.groupId = groupId;
    }

    // the service type acknowledged or denied on air: the alarm, or the group voice service whose emergency is cancelled
    const bool groupCancel = function == SuppDataFunction::GROUP_EMERG_CANCEL;
    const uint8_t lco = groupCancel ? (uint8_t)TSBKO::IOSP_GRP_VCH : (uint8_t)TSBKO::ISP_EMERG_ALRM_REQ;

    // An own unit's alarm on an own talkgroup keeps the local path. So does its group emergency cancellation, which the
    //  local path acknowledges; the group home also tells the serving systems of the group (BACA-B-1 6.6.8.2), so the
    //  cancellation is sent on to this system's FNE, which is that home, without anything more being aired.
    if (!source.wuid && !source.foreign && !foreignGroup) {
        if (groupCancel && negotiated() && acl::AccessControl::validateTGId(groupId)) {
            SuppDataMessage msg;
            msg.function = function;
            msg.groupDest = true;
            msg.source = source.suid;
            msg.destGroup = dest;
            ::ActivityLogEx(LOG_P25, true, "group emergency cancellation from %u ($%05X.$%03X) for group $%05X.$%03X.%u",
                source.suid.unitId, source.suid.netId, source.suid.sysId, dest.netId, dest.sysId, dest.groupId);
            sendRequest(msg, lco, source, UnitParty(), groupId, false);
        }

        return false;
    }

    if (!foreignGroup && !acl::AccessControl::validateTGId(groupId)) {
        LogWarning(LOG_RF, "P25 ROAMING SD, %s denied, talkgroup not valid, srcId = %u, dstId = %u", P25RoamingSuppData::functionName(function),
            srcId, groupId);
        deny(srcId, groupId, ReasonCode::DENY_TGT_GROUP_NOT_VALID, lco);
        return true;
    }

    if (!negotiated()) {
        LogWarning(LOG_RF, "P25 ROAMING SD, %s with a roaming unit or a group of another system, roaming not negotiated with the FNE, srcId = %u, dstId = %u",
            P25RoamingSuppData::functionName(function), srcId, groupId);
        deny(srcId, groupId, ReasonCode::DENY_SYS_UNSUPPORTED_SVC, lco);
        return true;
    }

    if (!checkSource(source, lco, true, groupId)) {
        return true;
    }

    SuppDataMessage msg;
    msg.function = function;
    if (function == SuppDataFunction::EMERG_ALARM) {
        // the special information octets travel bit-exact (B-1); without them the request has no parameters
        ISP_EMERG_ALRM_REQ* isp = dynamic_cast<ISP_EMERG_ALRM_REQ*>(tsbk);
        if (isp != nullptr && (isp->getSpecialInfo1() != 0U || isp->getSpecialInfo2() != 0U)) {
            msg.paramLen = 2U;
            msg.params[0U] = isp->getSpecialInfo1();
            msg.params[1U] = isp->getSpecialInfo2();
        }

        LogWarning(LOG_RF, "P25 ROAMING SD, emergency alarm, src = $%05X.$%03X.%u (address %u), group = $%05X.$%03X.$%04X, siteId = $%02X",
            source.suid.netId, source.suid.sysId, source.suid.unitId, srcId, dest.netId, dest.sysId, dest.groupId, m_p25->m_siteData.siteId());
        ::ActivityLogEx(LOG_P25, true, "emergency alarm request from %u ($%05X.$%03X) for group $%05X.$%03X.%u, site $%02X",
            source.suid.unitId, source.suid.netId, source.suid.sysId, dest.netId, dest.sysId, dest.groupId, m_p25->m_siteData.siteId());
    }
    else if (groupCancel) {
        ::ActivityLogEx(LOG_P25, true, "group emergency cancellation from %u ($%05X.$%03X) for group $%05X.$%03X.%u",
            source.suid.unitId, source.suid.netId, source.suid.sysId, dest.netId, dest.sysId, dest.groupId);
    }
    else {
        ::ActivityLogEx(LOG_P25, true, "emergency alarm cancellation from %u ($%05X.$%03X) for group $%05X.$%03X.%u",
            source.suid.unitId, source.suid.netId, source.suid.sysId, dest.netId, dest.sysId, dest.groupId);
    }

    msg.groupDest = true;
    msg.source = source.suid;
    msg.destGroup = dest;

    // a group emergency cancellation reaches the consoles of each system it passes as roaming supplementary data only;
    //  no trunking block is sent for it, as a local one sends none either
    if (sendRequest(msg, lco, source, UnitParty(), groupId) && !groupCancel && m_p25->m_network != nullptr) {
        // this system's own peers (consoles, other sites) see the alarm as a local one, by the trunking block naming a
        //  roamer by its home identity; the FNE keeps that block off other systems' links
        uint8_t buffer[P25_TSDU_FRAME_LENGTH_BYTES];
        m_p25->m_control->writeNet_TSDU_From_RF(tsbk, buffer);
        m_p25->m_control->writeNetworkRF(tsbk, buffer, true);
    }

    return true;
}

/* Checks a roaming source against its home registration and service profile. */

bool SuppDataControl::checkSource(const UnitParty& source, uint8_t lco, bool emergency, uint32_t groupId)
{
    if (!source.wuid) {
        return true;
    }

    // the calling home refuses a source it has not registered (SDE_CALLING_NR); a roamer admitted without its home's
    //  answer is refused here the same way
    RoamingClient::Profile profile;
    if (!m_p25->m_roamingClient->roamerProfile(source.suid, profile)) {
        LogWarning(LOG_RF, "P25 ROAMING SD, request from a roamer not registered with its home, lco = $%02X, srcId = %u ($%05X.$%03X.%u)",
            lco, source.address, source.suid.netId, source.suid.sysId, source.suid.unitId);
        deny(source.address, groupId, ReasonCode::DENY_REQ_UNIT_NOT_REG_HOME, lco);
        return false;
    }

    // an emergency function is served whatever the roamer's access; the others follow its service profile
    if (!emergency && (profile.inhibited || profile.access == RoamAccess::NONE || profile.access == RoamAccess::EMERGENCY_ONLY)) {
        LogWarning(LOG_RF, "P25 ROAMING SD, request from a roamer not authorized by its home system, lco = $%02X, srcId = %u, access = %u, inhibited = %u",
            lco, source.address, profile.access, profile.inhibited);
        deny(source.address, groupId, ReasonCode::DENY_REQ_UNIT_NOT_AUTH, lco);
        return false;
    }

    return true;
}

/* Writes a deny response to a requesting SU. */

void SuppDataControl::deny(uint32_t address, uint32_t groupId, uint8_t reason, uint8_t lco)
{
    if (address == 0U) {
        return;
    }

    // a unit request does not name its target: TIA-102.AABC-D gives the additional information as zero when the
    //  units are not both at home
    const bool group = groupId != 0U;
    m_p25->m_control->writeRF_TSDU_Deny(address, groupId, reason, lco, group, group, true);
}

/* Gets the group an SU is affiliated to here, by its home identity. */

SGID SuppDataControl::affiliatedGroup(uint32_t address) const
{
    SGID sgid;
    const std::unordered_map<uint32_t, uint32_t> table = m_p25->m_affiliations->grpAffTable();
    auto it = table.find(address);
    if (it == table.end() || it->second == 0U || it->second > ROAM_MAX_GROUP_ID) {
        return sgid;
    }

    // a group homed in another system the unit is accepted on through the FNE
    uint8_t status = 0U;
    GroupServiceProfile profile;
    if (m_p25->m_roamingGroupClient->acceptedGroup(address, it->second, sgid, status, profile)) {
        return sgid;
    }

    // a local talkgroup that serves a group homed elsewhere names no group of this system until accepted
    for (const auto& entry : m_p25->m_roamingGroupMap) {
        if (entry.second == it->second) {
            return SGID();
        }
    }

    sgid.netId = m_p25->m_siteData.netId();
    sgid.sysId = m_p25->m_siteData.sysId();
    sgid.groupId = it->second;
    return sgid;
}

/* Builds, sends and records an SD_REQ with role calling serving. */

bool SuppDataControl::sendRequest(SuppDataMessage& msg, uint8_t lco, const UnitParty& source, const UnitParty& dest, uint32_t groupId,
    bool air, bool operatorRequest)
{
    RfssIdentity serving;
    m_p25->roamingContext(serving);
    const SGID affGroup = affiliatedGroup(source.address);

    bool repeated = false;
    std::vector<uint8_t> bytes;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // a unit request the SU repeats while it is pending is acknowledged again, not sent again; an operator's repeated
        //  request is not sent again either
        if (!msg.groupDest) {
            repeated = std::any_of(m_requests.begin(), m_requests.end(), [&](const Request& req) {
                return !req.group && req.function == msg.function && req.source.suid == source.suid && req.dest.suid == dest.suid;
            });
        }

        if (!repeated) {
            msg.subFunc = NET_SUBFUNC::ROAM_SD_REQ;
            msg.hopCount = ROAM_DEFAULT_HOP_COUNT;
            msg.txnId = allocate(m_nextTxnId);
            msg.tagSeq = allocate(m_nextTagSeq);
            msg.tagRfss = serving;
            msg.affGroup = affGroup;
            msg.targetRole = SuppDataRole::CALLING_SERVING;
            msg.result = 0U;
            msg.serving = RfssIdentity();

            // the request is recorded before it is sent, so the FNE's answer always finds it on the main loop
            Request req;
            req.txnId = msg.txnId;
            req.tagSeq = msg.tagSeq;
            req.function = msg.function;
            req.lco = lco;
            req.group = msg.groupDest;
            req.groupId = groupId;
            req.source = source;
            req.dest = dest;
            req.operatorRequest = operatorRequest;
            if (encode(msg, req.bytes)) {
                req.resend.start(0U);
            }
            bytes = req.bytes;
            m_requests.push_back(req);

            if (msg.groupDest) {
                OwnTag tag;
                tag.tagSeq = msg.tagSeq;
                tag.elapsedMs = 0U;
                m_ownTags.push_back(tag);
            }
        }
    }

    if (repeated) {
        if (air) {
            m_p25->m_control->writeRF_TSDU_ACK_FNE(source.address, lco, false, true);
        }
        return true;
    }

    if (!sendBytes(msg.subFunc, bytes)) {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            const uint32_t txnId = msg.txnId;
            const uint32_t tagSeq = msg.tagSeq;
            m_requests.erase(std::remove_if(m_requests.begin(), m_requests.end(), [txnId](const Request& req) { return req.txnId == txnId; }),
                m_requests.end());
            m_ownTags.erase(std::remove_if(m_ownTags.begin(), m_ownTags.end(), [tagSeq](const OwnTag& tag) { return tag.tagSeq == tagSeq; }),
                m_ownTags.end());
        }

        LogWarning(LOG_RF, "P25 ROAMING SD, %s not sent, no FNE link, srcId = %u", P25RoamingSuppData::functionName(msg.function), source.address);
        if (air) {
            deny(source.address, groupId, ReasonCode::DENY_NO_NET_RSRC_AVAIL, lco);
        }
        return false;
    }

    LogInfoEx(LOG_NET, "P25 ROAMING SD, request sent, %s, txnId = %08X, tag = %08X, src = $%05X.$%03X.%u (address %u), %s = $%05X.$%03X.$%06X",
        P25RoamingSuppData::functionName(msg.function), msg.txnId, msg.tagSeq, source.suid.netId, source.suid.sysId, source.suid.unitId,
        source.address, msg.groupDest ? "group" : "dst", msg.groupDest ? msg.destGroup.netId : msg.destUnit.netId,
        msg.groupDest ? msg.destGroup.sysId : msg.destUnit.sysId, msg.groupDest ? msg.destGroup.groupId : msg.destUnit.unitId);

    // the FNE is working on the request (TIA-102.AABD-B 10.x RFSS response, ACK_RSP_FNE sourced by the FNE); the
    //  emergency functions are acknowledged here as on a local alarm
    if (air) {
        m_p25->m_control->writeRF_TSDU_ACK_FNE(source.address, lco, false, true);
    }
    return true;
}

/* Airs the outcome of a request to the requesting SU. */

void SuppDataControl::airResult(const Request& req, uint8_t result)
{
    // an operator's request has no requester on air: its outcome is logged here and nothing is aired for it; the
    //  command itself reaches the unit as a delivery from the unit's home
    if (req.operatorRequest) {
        if (result == SuppDataResult::SUCCESS) {
            LogInfoEx(LOG_NET, "P25 ROAMING SD, operator %s acknowledged, txnId = %08X, dst = $%05X.$%03X.$%06X", P25RoamingSuppData::functionName(req.function),
                req.txnId, req.dest.suid.netId, req.dest.suid.sysId, req.dest.suid.unitId);
        }
        else {
            LogWarning(LOG_NET, "P25 ROAMING SD, operator %s not completed, txnId = %08X, dst = $%05X.$%03X.$%06X, result = $%02X",
                P25RoamingSuppData::functionName(req.function), req.txnId, req.dest.suid.netId, req.dest.suid.sysId, req.dest.suid.unitId,
                result);
        }
        return;
    }

    LogInfoEx(LOG_RF, "P25 ROAMING SD, result, %s, txnId = %08X, srcId = %u, result = $%02X", P25RoamingSuppData::functionName(req.function),
        req.txnId, req.source.address, result);

    // the emergency functions were acknowledged when sent; the result only reports delivery (BACD 2.1.1.1-3)
    if (req.group) {
        if (result != SuppDataResult::SUCCESS) {
            LogWarning(LOG_RF, "P25 ROAMING SD, %s not delivered, srcId = %u, dstId = %u, result = $%02X",
                P25RoamingSuppData::functionName(req.function), req.source.address, req.groupId, result);
        }
        return;
    }

    if (result != SuppDataResult::SUCCESS) {
        deny(req.source.address, 0U, denyReasonFor(result), req.lco);
        return;
    }

    // the target accepted: ACK_RSP_FNE addressed to the requesting SU as its target and sourced by the called SU
    //  (TIA-102.AABD-B 10.1.5, 10.2.5, 10.3.5, 10.5.6); naming two SUs, the abbreviated format serves only a requester
    //  at its home with a called SU of that home, otherwise the extended format names both by their full identities
    //  (TIA-102.AABC-E 6.2.1)
    if (!UnitParty::isPlainPair(req.source, req.dest)) {
        std::unique_ptr<MBT_IOSP_ACK_RSP> osp = std::make_unique<MBT_IOSP_ACK_RSP>();
        osp->setService(req.lco);
        osp->setSrcId(req.dest.address);
        osp->setSrcIdentity(req.dest.suid.netId, req.dest.suid.sysId, req.dest.suid.unitId);
        osp->setDstId(req.source.address);
        osp->setDstIdentity(req.source.suid.netId, req.source.suid.sysId, req.source.suid.unitId);
        m_p25->m_control->writeRF_TSDU_AMBT(osp.get(), true);
        return;
    }

    // the abbreviated ACK_RSP_FNE carries the requester in the Target Address and the called SU in the Additional
    //  Information
    std::unique_ptr<IOSP_ACK_RSP> iosp = std::make_unique<IOSP_ACK_RSP>();
    iosp->setAIV(true);
    iosp->setEX(false);
    iosp->setSrcId(req.source.address);
    iosp->setDstId(req.dest.address);
    iosp->setService(req.lco);
    m_p25->m_control->writeRF_TSDU_SBF_Imm(iosp.get(), true);
}

/* Handles an SD_REQ asking this host for the destination serving role. */

void SuppDataControl::handleDelivery(const SuppDataMessage& msg)
{
    // the FNE asks a host only for the destination serving role
    if (msg.targetRole != SuppDataRole::CALLED_SERVING) {
        LogWarning(LOG_NET, "P25 ROAMING SD, request for role %u not taken by a host, txnId = %08X, dropped", msg.targetRole, msg.txnId);
        return;
    }

    // what the delivery needs from outside this class is looked up before the mutex is taken: the group's talkgroup
    //  here, or the destination's registration and the source's address here
    RfssIdentity serving;
    uint32_t wgid = 0U;
    bool groupHere = false;
    UnitParty dest;
    bool destHere = false;
    uint8_t ackLco = 0U;
    uint32_t ackValue = 0U;
    bool delivered = false;
    uint32_t srcAddress = 0U;
    UnitParty source;
    bool extended = false;
    if (msg.groupDest) {
        m_p25->roamingContext(serving);
        groupHere = m_p25->resolveRoamingGroup(msg.destGroup.netId, msg.destGroup.sysId, msg.destGroup.groupId, wgid);
    }
    else {
        // the destination SU must be registered at this site
        destHere = m_p25->m_enableControl && m_p25->homeUnitParty(msg.destUnit, dest) && dest.address != 0U &&
            m_p25->m_affiliations->isUnitReg(dest.address);
        delivered = expectedAck(msg.function, ackLco, ackValue);

        // the source is named by its address here: its WUID when it roams here, its Unit ID when it is an own unit; a
        //  system-directed extended function names the FNE when the source has no address here
        const bool sourceKnown = m_p25->homeUnitParty(msg.source, source);
        if (sourceKnown) {
            srcAddress = source.address;
        }

        if (srcAddress == 0U && ackLco == TSBKO::IOSP_EXT_FNCT) {
            srcAddress = WUID_FNE;
        }

        // the abbreviated formats serve only a destination at its home whose source shares that home; otherwise the
        //  extended format names both parties by their full identities (TIA-102.AABC-E 6.2.4, 6.2.6, 6.2.10, 6.2.17,
        //  6.2.18)
        extended = destHere && sourceKnown && !UnitParty::isPlainPair(source, dest);
    }

    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // a request repeated on the hop is answered again once answered, and otherwise ignored
        auto repeat = std::find_if(m_deliveries.begin(), m_deliveries.end(), [&](const Delivery& delivery) {
            return !delivery.local && delivery.req.txnId == msg.txnId && delivery.req.tagSeq == msg.tagSeq &&
                delivery.req.tagRfss == msg.tagRfss;
        });
        if (repeat != m_deliveries.end()) {
            if (repeat->answered) {
                queueSend(actions, repeat->answer);
            }
        }
        else {
            LogInfoEx(LOG_NET, "P25 ROAMING SD, delivery, %s, txnId = %08X, tag = $%05X.$%03X.%u/%08X, src = $%05X.$%03X.%u, %s = $%05X.$%03X.$%06X",
                P25RoamingSuppData::functionName(msg.function), msg.txnId, msg.tagRfss.netId, msg.tagRfss.sysId, msg.tagRfss.rfssId, msg.tagSeq,
                msg.source.netId, msg.source.sysId, msg.source.unitId, msg.groupDest ? "group" : "dst",
                msg.groupDest ? msg.destGroup.netId : msg.destUnit.netId, msg.groupDest ? msg.destGroup.sysId : msg.destUnit.sysId,
                msg.groupDest ? msg.destGroup.groupId : msg.destUnit.unitId);

            m_deliveries.push_back(Delivery());
            Delivery& delivery = m_deliveries.back();
            delivery.req = msg;

            if (msg.groupDest) {
                // this host's own group request coming back is not repeated
                const bool own = msg.tagRfss == serving &&
                    std::any_of(m_ownTags.begin(), m_ownTags.end(), [&](const OwnTag& tag) { return tag.tagSeq == msg.tagSeq; });
                if (own) {
                    LogInfoEx(LOG_NET, "P25 ROAMING SD, own %s returned, not repeated, tag = %08X", P25RoamingSuppData::functionName(msg.function), msg.tagSeq);
                    answerDelivery(actions, delivery, SuppDataResult::SUCCESS);
                }
                // group supplementary data is never routed to mobile SUs (BACD 2.1.1 item 2), and a control channel does
                //  not air a network emergency alarm; the site takes the request and nothing is aired
                else if (!groupHere) {
                    LogWarning(LOG_NET, "P25 ROAMING SD, %s for a group with no talkgroup here, group = $%05X.$%03X.$%04X",
                        P25RoamingSuppData::functionName(msg.function), msg.destGroup.netId, msg.destGroup.sysId, msg.destGroup.groupId);
                    answerDelivery(actions, delivery, SuppDataResult::SDE_UNSUCCESSFUL_FWD);
                }
                else {
                    if (msg.function == SuppDataFunction::EMERG_ALARM) {
                        ::ActivityLogEx(LOG_P25, false, "emergency alarm from %u ($%05X.$%03X) for TG %u", msg.source.unitId, msg.source.netId,
                            msg.source.sysId, wgid);
                    }

                    answerDelivery(actions, delivery, SuppDataResult::SUCCESS);
                }
            }
            else if (!destHere) {
                LogInfoEx(LOG_NET, "P25 ROAMING SD, destination unit not registered here, dst = $%05X.$%03X.%u", msg.destUnit.netId, msg.destUnit.sysId,
                    msg.destUnit.unitId);
                answerDelivery(actions, delivery, SuppDataResult::SDE_SU_NR_AT_SERVING);
            }
            else if (!delivered) {
                LogWarning(LOG_NET, "P25 ROAMING SD, %s not delivered by this host, dstId = %u", P25RoamingSuppData::functionName(msg.function),
                    dest.address);
                answerDelivery(actions, delivery, SuppDataResult::SDE_UNSUCCESSFUL_FWD);
            }
            else if (srcAddress == 0U && !extended) {
                // only the extended formats name a source with no address here
                LogWarning(LOG_NET, "P25 ROAMING SD, %s source has no address here, not delivered, dstId = %u",
                    P25RoamingSuppData::functionName(msg.function), dest.address);
                answerDelivery(actions, delivery, SuppDataResult::SDE_UNSUCCESSFUL_FWD);
            }
            else {
                delivery.srcAddress = srcAddress;
                delivery.dstAddress = dest.address;
                delivery.extended = extended;
                delivery.srcIdentity = source.suid;
                delivery.dstIdentity = dest.suid;
                const Delivery aired = delivery;
                actions.push_back([this, aired]() { airDelivery(aired); });

                // a roamer is considered radio inhibited from the command on, acknowledged or not (TIA-102.AABD-B 13.3.1);
                //  the inhibit replaces an uninhibit still pending here
                if (msg.function == SuppDataFunction::RADIO_INHIBIT) {
                    endPendingUninhibit(msg.destUnit);
                    if (m_p25->m_roamingClient != nullptr) {
                        const SUID roamer = msg.destUnit;
                        actions.push_back([this, roamer]() { m_p25->m_roamingClient->setRoamerInhibited(roamer, true); });
                    }
                }
            }
        }
    }

    runActions(actions);
}

/* Airs the OSP of a delivery to the destination SU. */

bool SuppDataControl::airDelivery(const Delivery& delivery)
{
    const SuppDataMessage& msg = delivery.req;
    ControlSignaling* control = m_p25->m_control;
    const SUID& src = delivery.srcIdentity;
    const SUID& dst = delivery.dstIdentity;
    switch (msg.function) {
    case SuppDataFunction::CALL_ALERT:
    {
        if (delivery.extended) {
            std::unique_ptr<MBT_IOSP_CALL_ALRT> osp = std::make_unique<MBT_IOSP_CALL_ALRT>();
            osp->setSrcId(delivery.srcAddress);
            osp->setDstId(delivery.dstAddress);
            osp->setSrcIdentity(src.netId, src.sysId, src.unitId);
            osp->setDstIdentity(dst.netId, dst.sysId, dst.unitId);
            control->writeRF_TSDU_AMBT(osp.get(), true);
            return true;
        }

        std::unique_ptr<IOSP_CALL_ALRT> osp = std::make_unique<IOSP_CALL_ALRT>();
        osp->setSrcId(delivery.srcAddress);
        osp->setDstId(delivery.dstAddress);
        control->writeRF_TSDU_SBF_Imm(osp.get(), true);
        return true;
    }
    case SuppDataFunction::SHORT_MESSAGE:
    {
        const uint16_t message = GET_UINT16(msg.params, 0U);
        if (delivery.extended) {
            std::unique_ptr<MBT_IOSP_MSG_UPDT> osp = std::make_unique<MBT_IOSP_MSG_UPDT>();
            osp->setSrcId(delivery.srcAddress);
            osp->setDstId(delivery.dstAddress);
            osp->setSrcIdentity(src.netId, src.sysId, src.unitId);
            osp->setDstIdentity(dst.netId, dst.sysId, dst.unitId);
            osp->setMessage(message);
            control->writeRF_TSDU_AMBT(osp.get(), true);
            return true;
        }

        std::unique_ptr<IOSP_MSG_UPDT> osp = std::make_unique<IOSP_MSG_UPDT>();
        osp->setSrcId(delivery.srcAddress);
        osp->setDstId(delivery.dstAddress);
        osp->setMessage(message);
        control->writeRF_TSDU_SBF_Imm(osp.get(), true);
        return true;
    }
    case SuppDataFunction::STATUS_UPDATE:
    {
        const uint16_t status = GET_UINT16(msg.params, 0U);
        if (delivery.extended) {
            std::unique_ptr<MBT_IOSP_STS_UPDT> osp = std::make_unique<MBT_IOSP_STS_UPDT>();
            osp->setSrcId(delivery.srcAddress);
            osp->setDstId(delivery.dstAddress);
            osp->setSrcIdentity(src.netId, src.sysId, src.unitId);
            osp->setDstIdentity(dst.netId, dst.sysId, dst.unitId);
            osp->setStatus(status);
            control->writeRF_TSDU_AMBT(osp.get(), true);
            return true;
        }

        std::unique_ptr<IOSP_STS_UPDT> osp = std::make_unique<IOSP_STS_UPDT>();
        osp->setSrcId(delivery.srcAddress);
        osp->setDstId(delivery.dstAddress);
        osp->setStatus(status);
        control->writeRF_TSDU_SBF_Imm(osp.get(), true);
        return true;
    }
    case SuppDataFunction::STATUS_QUERY:
    {
        if (delivery.extended) {
            std::unique_ptr<MBT_OSP_STS_Q> osp = std::make_unique<MBT_OSP_STS_Q>();
            osp->setSrcId(delivery.srcAddress);
            osp->setDstId(delivery.dstAddress);
            osp->setSrcIdentity(src.netId, src.sysId, src.unitId);
            osp->setDstIdentity(dst.netId, dst.sysId, dst.unitId);
            control->writeRF_TSDU_AMBT(osp.get(), true);
            return true;
        }

        std::unique_ptr<OSP_STS_Q> osp = std::make_unique<OSP_STS_Q>();
        osp->setSrcId(delivery.srcAddress);
        osp->setDstId(delivery.dstAddress);
        control->writeRF_TSDU_SBF_Imm(osp.get(), true);
        return true;
    }
    case SuppDataFunction::RADIO_CHECK:
    case SuppDataFunction::RADIO_INHIBIT:
    case SuppDataFunction::RADIO_UNINHIBIT:
    {
        const uint32_t func = (msg.function == SuppDataFunction::RADIO_CHECK) ? ExtendedFunctions::CHECK :
            (msg.function == SuppDataFunction::RADIO_INHIBIT) ? ExtendedFunctions::INHIBIT : ExtendedFunctions::UNINHIBIT;

        // the extended format carries the source's Source ID as the argument, qualified by its home system
        if (delivery.extended) {
            control->writeRF_TSDU_Ext_Func_Extended(func, src.unitId, src.netId, src.sysId, delivery.dstAddress);
            return true;
        }

        control->writeRF_TSDU_Ext_Func(func, delivery.srcAddress, delivery.dstAddress, true);
        return true;
    }
    default:
        return false;
    }
}

/* Answers a delivery with SD_RSP and keeps it to answer a repeated request. */

void SuppDataControl::answerDelivery(ActionList& actions, Delivery& delivery, uint8_t result, const uint8_t* params, uint8_t paramLen)
{
    // an uninhibit aired again on this host's own belongs to no transaction, so nothing is answered for it
    if (delivery.local) {
        LogInfoEx(LOG_RF, "P25 ROAMING SD, pending %s ended, dstId = %u, result = $%02X", P25RoamingSuppData::functionName(delivery.req.function),
            delivery.dstAddress, result);
        delivery.answered = true;
        delivery.elapsedMs = 0U;
        return;
    }

    SuppDataMessage rsp = delivery.req;
    rsp.subFunc = NET_SUBFUNC::ROAM_SD_RSP;
    rsp.hopCount = ROAM_DEFAULT_HOP_COUNT;
    rsp.targetRole = 0U;
    rsp.result = result;
    rsp.serving = RfssIdentity();
    rsp.paramLen = 0U;
    if (params != nullptr && result == SuppDataResult::SUCCESS && paramLen <= ROAM_SD_MAX_PARAMS) {
        rsp.paramLen = paramLen;
        ::memcpy(rsp.params, params, paramLen);
    }

    LogInfoEx(LOG_NET, "P25 ROAMING SD, delivery answered, %s, txnId = %08X, result = $%02X", P25RoamingSuppData::functionName(rsp.function),
        rsp.txnId, result);

    queueSend(actions, rsp);
    delivery.answered = true;
    delivery.answer = rsp;
    delivery.elapsedMs = 0U;
}

/* Matches an inbound response TSBK to a delivery waiting for the destination SU's acknowledgement. */

bool SuppDataControl::processAcknowledgement(ActionList& actions, lc::TSBK* tsbk)
{
    for (Delivery& delivery : m_deliveries) {
        uint8_t ackLco = 0U;
        uint32_t ackValue = 0U;
        if (delivery.answered || !expectedAck(delivery.req.function, ackLco, ackValue) || tsbk->getLCO() != ackLco) {
            continue;
        }

        // an extended response names the unit it answers by its full identity (TIA-102.AABC-E 6.1.1.2, 6.1.7.2,
        //  6.1.14.2): the delivery's source
        const bool extendedRsp = dynamic_cast<lc::AMBT*>(tsbk) != nullptr;
        const SUID& src = delivery.srcIdentity;

        switch (ackLco) {
        case TSBKO::IOSP_ACK_RSP:
            // ACK_RSP_U from the destination SU, addressed to the source (TIA-102.AABD-B 10.1.4, 10.2.4, 10.3.4, 10.5.5)
            if (tsbk->getSrcId() != delivery.dstAddress || tsbk->getService() != (uint8_t)ackValue) {
                continue;
            }

            if (extendedRsp ? (tsbk->getNetId() != src.netId || tsbk->getSysId() != src.sysId || tsbk->getDstId() != src.unitId) :
                (tsbk->getAIV() && tsbk->getDstId() != delivery.srcAddress)) {
                continue;
            }

            answerDelivery(actions, delivery, SuppDataResult::SUCCESS);
            return true;

        case TSBKO::ISP_STS_Q_RSP:
        {
            // user status and unit status, the s-qry response parameters (BACD 3.9.6 Table 9)
            uint16_t status = 0U;
            if (ISP_STS_Q_RSP* rsp = dynamic_cast<ISP_STS_Q_RSP*>(tsbk)) {
                status = rsp->getStatus();
            }
            else if (MBT_ISP_STS_Q_RSP* ext = dynamic_cast<MBT_ISP_STS_Q_RSP*>(tsbk)) {
                if (ext->getNetId() != src.netId || ext->getSysId() != src.sysId || ext->getDstId() != src.unitId) {
                    continue;
                }

                status = ext->getStatus();
            }
            else {
                continue;
            }

            if (tsbk->getSrcId() != delivery.dstAddress) {
                continue;
            }

            uint8_t params[2U];
            SET_UINT16(status, params, 0U);
            answerDelivery(actions, delivery, SuppDataResult::SUCCESS, params, 2U);
            return true;
        }

        case TSBKO::IOSP_EXT_FNCT:
        {
            // EXT_FNCT_RSP: the responding unit is in the source address field (TIA-102.AABC-D 6.1.7); the extended
            //  form's argument is the Target ID of the unit that sent the command
            uint32_t function = 0U;
            if (IOSP_EXT_FNCT* rsp = dynamic_cast<IOSP_EXT_FNCT*>(tsbk)) {
                function = rsp->getExtendedFunction();
            }
            else if (MBT_IOSP_EXT_FNCT* ext = dynamic_cast<MBT_IOSP_EXT_FNCT*>(tsbk)) {
                if (ext->getNetId() != src.netId || ext->getSysId() != src.sysId || ext->getSrcId() != src.unitId) {
                    continue;
                }

                function = ext->getExtendedFunction();
            }
            else {
                continue;
            }

            if (tsbk->getDstId() != delivery.dstAddress || function != ackValue) {
                continue;
            }

            LogInfoEx(LOG_RF, "P25 ROAMING SD, %s acknowledged, dstId = %u", P25RoamingSuppData::functionName(delivery.req.function),
                delivery.dstAddress);
            answerDelivery(actions, delivery, SuppDataResult::SUCCESS);

            // an acknowledged uninhibit makes a roamer a normal unit again, with nothing pending (TIA-102.AABD-B 13.4.1)
            if (delivery.req.function == SuppDataFunction::RADIO_UNINHIBIT) {
                endPendingUninhibit(delivery.req.destUnit);
                if (m_p25->m_roamingClient != nullptr) {
                    const SUID roamer = delivery.req.destUnit;
                    actions.push_back([this, roamer]() { m_p25->m_roamingClient->setRoamerInhibited(roamer, false); });
                }
            }
            return true;
        }

        default:
            break;
        }
    }

    return false;
}

/* Ends the pending Radio Uninhibit of a roamer. */

void SuppDataControl::endPendingUninhibit(const SUID& suid)
{
    m_pendingUninhibits.erase(std::remove_if(m_pendingUninhibits.begin(), m_pendingUninhibits.end(),
        [&](const Delivery& delivery) { return delivery.req.destUnit == suid; }), m_pendingUninhibits.end());

    // an own unit is named by this system's identity and its Unit ID is its address
    if (suid.netId == m_p25->m_siteData.netId() && suid.sysId == m_p25->m_siteData.sysId()) {
        m_pendingOwnUninhibits.erase(std::remove(m_pendingOwnUninhibits.begin(), m_pendingOwnUninhibits.end(), suid.unitId),
            m_pendingOwnUninhibits.end());
    }
}

/* Holds the Radio Uninhibit of an own unit pending. */

void SuppDataControl::holdOwnUninhibit(uint32_t address)
{
    if (std::find(m_pendingOwnUninhibits.begin(), m_pendingOwnUninhibits.end(), address) == m_pendingOwnUninhibits.end()) {
        m_pendingOwnUninhibits.push_back(address);
    }
}

/* Handles an SD_RSP for a request this host sent. */

void SuppDataControl::handleResponse(const SuppDataMessage& msg)
{
    Request req;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = std::find_if(m_requests.begin(), m_requests.end(), [&](const Request& pending) { return pending.txnId == msg.txnId; });
        if (it == m_requests.end()) {
            LogWarning(LOG_NET, "P25 ROAMING SD, response matches no request, txnId = %08X, result = $%02X, dropped", msg.txnId, msg.result);
            return;
        }

        if (msg.tagSeq != it->tagSeq || msg.function != it->function) {
            LogWarning(LOG_NET, "P25 ROAMING SD, response does not match its request, txnId = %08X, dropped", msg.txnId);
            return;
        }

        req = *it;
        m_requests.erase(it);
    }

    airResult(req, msg.result);
}

/* Handles an SD_SRSP for a delivery. */

void SuppDataControl::handleSecondary(const SuppDataMessage& msg)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = std::find_if(m_deliveries.begin(), m_deliveries.end(), [&](const Delivery& delivery) {
        return !delivery.local && delivery.req.txnId == msg.txnId && delivery.req.tagSeq == msg.tagSeq;
    });
    if (it == m_deliveries.end()) {
        LogWarning(LOG_NET, "P25 ROAMING SD, secondary response matches no delivery, txnId = %08X, dropped", msg.txnId);
        return;
    }

    LogInfoEx(LOG_NET, "P25 ROAMING SD, secondary response, %s, txnId = %08X, result = $%02X", P25RoamingSuppData::functionName(msg.function),
        msg.txnId, msg.result);

    // the procedure has ended elsewhere; a delivery still waiting stops repeating and is not answered
    if (!it->answered) {
        it->answered = true;
        it->answer = SuppDataMessage();
        it->elapsedMs = 0U;
    }
}

/* Gets the on-air acknowledgement a function's destination SU answers with. */

bool SuppDataControl::expectedAck(uint8_t function, uint8_t& lco, uint32_t& value)
{
    lco = TSBKO::IOSP_ACK_RSP;
    value = 0U;
    switch (function) {
    case SuppDataFunction::CALL_ALERT:
        value = TSBKO::IOSP_CALL_ALRT;
        return true;
    case SuppDataFunction::SHORT_MESSAGE:
        value = TSBKO::IOSP_MSG_UPDT;
        return true;
    case SuppDataFunction::STATUS_UPDATE:
        value = TSBKO::IOSP_STS_UPDT;
        return true;
    case SuppDataFunction::STATUS_QUERY:
        lco = TSBKO::ISP_STS_Q_RSP;
        return true;
    case SuppDataFunction::RADIO_CHECK:
        lco = TSBKO::IOSP_EXT_FNCT;
        value = ExtendedFunctions::CHECK_ACK;
        return true;
    case SuppDataFunction::RADIO_INHIBIT:
        lco = TSBKO::IOSP_EXT_FNCT;
        value = ExtendedFunctions::INHIBIT_ACK;
        return true;
    case SuppDataFunction::RADIO_UNINHIBIT:
        lco = TSBKO::IOSP_EXT_FNCT;
        value = ExtendedFunctions::UNINHIBIT_ACK;
        return true;
    default:
        // radio unit monitor is not delivered: IOSP_RAD_MON::encode() adds the source and target addresses into one
        //  field, so the command it would air does not name the target; radio detach and individual regroup have no
        //  OSP here
        return false;
    }
}

/* Maps an SD result to the deny reason aired to the requesting SU. */

uint8_t SuppDataControl::denyReasonFor(uint8_t result)
{
    // the FNE's host contract table; several results have no exact AABC reason and use the closest one
    switch (result) {
    case SuppDataResult::SDE_CALLING_NR:
        return ReasonCode::DENY_REQ_UNIT_NOT_REG_HOME;
    case SuppDataResult::SDE_CALLING_UNKNOWN:
    case SuppDataResult::SDE_CALLING_INHIBITED:
        return ReasonCode::DENY_REQ_UNIT_NOT_VALID;
    case SuppDataResult::SDE_CALLING_NOT_AUTH:
        return ReasonCode::DENY_REQ_UNIT_NOT_AUTH;
    case SuppDataResult::SDE_CALLED_NR:
        return ReasonCode::DENY_TGT_UNIT_NOT_REG_HOME;
    case SuppDataResult::SDE_CALLED_UNKNOWN:
    case SuppDataResult::SDE_OBSOLETE_CALLED_UNKNOWN:
    case SuppDataResult::SDE_CALLED_INHIBITED:
        return ReasonCode::DENY_TGT_UNIT_NOT_VALID;
    case SuppDataResult::SDE_CALLED_NOT_AUTH:
        return ReasonCode::DENY_TGT_UNIT_NOT_AUTH;
    case SuppDataResult::SDE_HOME_RFSS_UNKNOWN:
        return ReasonCode::DENY_TGT_HOME_UNKNOWN;
    case SuppDataResult::SDE_GROUP_UNKNOWN:
    case SuppDataResult::SDE_OBSOLETE_GROUP_UNKNOWN:
    case SuppDataResult::SDE_NULL_TARGET:
        return ReasonCode::DENY_TGT_GROUP_NOT_VALID;
    case SuppDataResult::SDE_SU_NR_AT_SERVING:
    case SuppDataResult::SDE_UNSUCCESSFUL_FWD:
        return ReasonCode::DENY_TGT_UNIT_UNAVAILABLE;
    case SuppDataResult::SDE_RESPONSE_TIMEOUT:
        return ReasonCode::DENY_CALL_TIMEOUT;
    case SuppDataResult::SDE_TRANSPORT_FAILURE:
    case SuppDataResult::SDE_DOWNSTREAM_TIMEOUT:
        return ReasonCode::DENY_NO_NET_RSRC_AVAIL;
    default:
        return ReasonCode::DENY_SYS_UNSUPPORTED_SVC;
    }
}
