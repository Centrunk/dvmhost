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
#include "common/network/roaming/P25Roaming.h"
#include "common/network/RTPFNEHeader.h"
#include "common/Log.h"
#include "p25/UnitCallControl.h"
#include "p25/packet/ControlSignaling.h"
#include "p25/lookups/P25AffiliationLookup.h"
#include "p25/Control.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::packet;
using namespace network;
using namespace network::roaming;

#include <algorithm>
#include <cassert>
#include <chrono>

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

/** @brief Time the called unit has to answer an availability check, in seconds (as the local unit-to-unit check). */
const uint32_t UNIT_CALL_ANSWER_TIMEOUT = 15U;
/** @brief Time a call waits for a voice channel at this site before it fails, in seconds; shorter than the FNE's
 *  setup and confirm timers so the failure is signaled before the FNE gives up. */
const uint32_t UNIT_CALL_RF_WAIT_TIMEOUT = 10U;
/** @brief Lifetime of the voice channel a calling serving host takes for a confirmed call, in seconds (as a local
 *  unit-to-unit grant). */
const uint32_t UNIT_CALL_GRANT_TIMEOUT = 15U;
/** @brief Lifetime of the voice channel a called serving host reserves until CALL_CONFIRM arrives, in seconds. */
const uint32_t UNIT_CALL_RESERVE_TIMEOUT = ROAM_CALL_CONFIRM_TIMEOUT_MS / 1000U;
/** @brief Service options priority field. */
const uint8_t SVC_OPT_PRIORITY = 0x07U;
/** @brief Lifetime of a pending availability transaction between own units, in seconds. */
const uint32_t U2U_AVAILABILITY_TIMER_TIMEOUT = 15U;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a call record. */

UnitCallControl::Call::Call() :
    role(CallRole::CALLING_SERVING),
    state(State::SETUP_SENT),
    segmentId(0U),
    callId(0U),
    origin(),
    caller(),
    called(),
    flags(0U),
    priority(0U),
    serviceOptions(0U),
    initialTx(CallInitialTx::NONE),
    rfWaitSent(false),
    inCallRoaming(false),
    grantOwner(0U),
    timer(1000U, 0U),
    serial(0U),
    setup(),
    answerSubFunc(0U),
    answer(),
    resend()
{
    /* stub */
}

/* Initializes a new instance of the UnitCallControl class. */

UnitCallControl::UnitCallControl(Control* p25) :
    m_p25(p25),
    m_calls(),
    m_nextId((uint32_t)std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count()),
    m_nextSerial(0U),
    m_mutex(),
    m_nowMs(0U),
    m_answers(ROAM_HOST_ANSWER_CACHE_MAX),
    m_acks(ROAM_HOST_ANSWER_CACHE_MAX),
    m_request(),
    m_u2uAvailabilityTransactions()
{
    assert(p25 != nullptr);
}

/* Processes a unit-to-unit voice service request from RF whose parties run call control. */

void UnitCallControl::processRequest(const UnitParty& caller, const UnitParty& called, uint8_t serviceOptions)
{
    if (processHeldRequest(caller, called)) {
        return;
    }

    ActionList actions;
    std::unique_lock<std::mutex> lock(m_mutex);

    // call control needs the FNE to have confirmed it for this link
    if (!negotiated()) {
        LogWarning(LOG_RF, "P25 ROAMING CALL, unit-to-unit request with a roaming or foreign unit, unit call control not negotiated with the FNE, srcId = %u",
            caller.address);
        denyCaller(actions, caller.address, ReasonCode::DENY_SYS_UNSUPPORTED_SVC);
        lock.unlock();
        runActions(actions);
        return;
    }

    // the calling serving RFSS registers the calling SU with its home before any call (BACA 6.5.1); a roamer
    //  admitted without that registration has no unit-to-unit service
    RoamingClient::Profile profile;
    const bool held = caller.wuid && m_p25->m_roamingClient->roamerProfile(caller.suid, profile);
    if (caller.wuid && !held) {
        LogWarning(LOG_RF, "P25 ROAMING CALL, unit-to-unit request from a roamer not registered with its home, srcId = %u ($%05X.$%03X.%u)",
            caller.address, caller.suid.netId, caller.suid.sysId, caller.suid.unitId);
        denyCaller(actions, caller.address, ReasonCode::DENY_REQ_UNIT_NOT_REG_HOME);
        lock.unlock();
        runActions(actions);
        return;
    }

    const bool protectedAudio = (serviceOptions & LC_SVC_OPT_ENCRYPTION) != 0U;
    if (held && profile.hasUnitProfile && protectedAudio && !profile.unitProfile.secure) {
        LogWarning(LOG_RF, "P25 ROAMING CALL, protected unit-to-unit request from a roamer whose profile has no secure operation, srcId = %u",
            caller.address);
        denyCaller(actions, caller.address, ReasonCode::DENY_PROTECT_OPTION_NOT_VALID);
        lock.unlock();
        runActions(actions);
        return;
    }

    // a unit starting another call gives up a call still being set up; an established call keeps it busy
    auto busy = findByAddress(caller.address);
    if (busy != m_calls.end()) {
        if (busy->state == State::CONNECTED) {
            denyCaller(actions, caller.address, ReasonCode::DENY_SVC_IN_USE);
            lock.unlock();
            runActions(actions);
            return;
        }

        sendRelease(actions, *busy, (busy->role == CallRole::CALLING_SERVING) ? CallReleaseReason::CANCEL : CallReleaseReason::NORMAL);
        erase(actions, busy);
    }

    // the setup preference is the caller's u-prefsetup; an own unit has no profile here and follows the site's
    //  availability check setting
    bool direct = !m_p25->m_control->m_unitToUnitAvailCheck;
    uint8_t priority = serviceOptions & SVC_OPT_PRIORITY;
    if (caller.wuid) {
        direct = profile.hasUnitProfile && profile.unitProfile.prefSetup == RoamPrefSetup::DIRECT;
        if (profile.hasUnitProfile && profile.unitProfile.priority != 0U) {
            priority = profile.unitProfile.priority;
        }
    }

    Call call;
    call.role = CallRole::CALLING_SERVING;
    call.state = State::SETUP_SENT;
    call.segmentId = allocateId();
    call.callId = allocateId();
    call.origin.netId = m_p25->m_siteData.netId();
    call.origin.sysId = m_p25->m_siteData.sysId();
    call.origin.rfssId = m_p25->m_siteData.rfssId();
    call.caller = caller;
    call.called = called;
    call.flags = (uint8_t)((direct ? ROAM_CALL_FLAG_DIRECT : 0U) | (protectedAudio ? ROAM_CALL_FLAG_PROTECTED : 0U) |
        (((serviceOptions & LC_SVC_OPT_EMERGENCY) != 0U) ? ROAM_CALL_FLAG_EMERGENCY : 0U));
    call.priority = priority;
    call.serviceOptions = serviceOptions;

    CallMessage msg = messageFor(call, NET_SUBFUNC::ROAM_CALL_SETUP);
    msg.targetRole = CallRole::CALLING_SERVING;
    msg.flags = call.flags;
    msg.priority = call.priority;
    msg.serviceOptions = call.serviceOptions;
    msg.initialTx = CallInitialTx::NONE;

    // the record is held before the setup is sent, so the FNE's answer always finds it on the main loop; the setup is
    //  retransmitted unchanged until answered (see clock())
    call.serial = ++m_nextSerial;
    call.timer.setTimeout(ROAM_CALL_SETUP_TIMEOUT_MS / 1000U);
    call.timer.start();
    const bool encoded = encode(msg, call.setup);
    if (encoded) {
        call.resend.start(m_nowMs, false);
    }
    m_calls.push_back(call);
    lock.unlock();

    runActions(actions);
    if (!encoded || !sendBytes(msg.subFunc, call.setup)) {
        LogWarning(LOG_RF, "P25 ROAMING CALL, unit-to-unit setup not sent, no FNE link, srcId = %u", caller.address);
        {
            std::lock_guard<std::mutex> relock(m_mutex);
            auto it = findBySerial(call.serial);
            if (it != m_calls.end()) {
                erase(actions, it);
            }
        }

        denyCaller(actions, caller.address, ReasonCode::DENY_NO_NET_RSRC_AVAIL);
        runActions(actions);
        return;
    }

    LogInfoEx(LOG_RF, "P25 ROAMING CALL, setup sent, callId = %08X, calling = $%05X.$%03X.%u (address %u), called = $%05X.$%03X.%u (address %u), direct = %u",
        call.callId, caller.suid.netId, caller.suid.sysId, caller.suid.unitId, caller.address, called.suid.netId, called.suid.sysId,
        called.suid.unitId, called.address, direct);

    // the FNE is working on the request (TIA-102.AABD-B 7.3.2.1)
    m_p25->m_control->writeRF_TSDU_ACK_FNE(caller.address, TSBKO::IOSP_UU_VCH, false, true);
}

/* Processes a unit-to-unit answer response from RF. */

bool UnitCallControl::processAnswer(const UnitParty& answerer, const UnitParty& caller, uint8_t response)
{
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = std::find_if(m_calls.begin(), m_calls.end(), [&](const Call& call) {
            return call.role == CallRole::CALLED_SERVING && call.called.suid == answerer.suid && call.caller.suid == caller.suid;
        });
        if (it == m_calls.end()) {
            return false;
        }

        if (it->state != State::AWAIT_ANSWER) {
            return true;
        }

        switch (response) {
        case ResponseCode::ANS_PROCEED:
            LogInfoEx(LOG_RF, "P25 ROAMING CALL, called unit proceeds, callId = %08X, address = %u", it->callId, answerer.address);
            advanceRf(actions, it);
            break;
        case ResponseCode::ANS_DENY:
            LogInfoEx(LOG_RF, "P25 ROAMING CALL, called unit refuses, callId = %08X, address = %u", it->callId, answerer.address);
            sendResult(actions, *it, CallResult::VCE_CALLED_SU_REFUSE_CALL);
            erase(actions, it);
            break;
        case ResponseCode::ANS_WAIT:
        {
            // the called unit is alerting its user; each wait restarts the answer timer
            CallMessage msg = messageFor(*it, NET_SUBFUNC::ROAM_CALL_PROGRESS);
            msg.progress = CallProgress::RINGING;
            answerSetup(actions, *it, msg);
            it->timer.start();
        }
        break;
        default:
            LogWarning(LOG_RF, "P25 ROAMING CALL, invalid answer response = $%02X ignored, callId = %08X", response, it->callId);
            break;
        }
    }

    runActions(actions);
    return true;
}

/* Routes a unit-to-unit voice service request from RF to call control or to the existing unit-to-unit path. */

void UnitCallControl::processVoiceRequest(const UnitParty& caller, const UnitParty& called, uint8_t serviceOptions, uint8_t mfId)
{
    // a call with a roaming SU or an SU of another system is set up with the FNE by call control;
    //  calls between own units keep the path below
    if (!UnitParty::isPlainPair(caller, called)) {
        processRequest(caller, called, serviceOptions);
        return;
    }

    // a call between own units continues an active call, or starts an availability check
    processAvailabilityRequest(caller, called, serviceOptions, mfId);
}

/* Finds the calling unit of an availability check aired to a unit when the calling unit has no address here. */

bool UnitCallControl::pendingCaller(uint32_t calledAddress, UnitParty& caller) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const Call& call : m_calls) {
        if (call.role == CallRole::CALLED_SERVING && call.state == State::AWAIT_ANSWER && call.called.address == calledAddress &&
            call.caller.address == 0U) {
            caller = call.caller;
            return true;
        }
    }

    return false;
}

/* Finds both parties of a granted call from the addresses its unit-to-unit voice names them by on air. */

bool UnitCallControl::grantedParties(uint32_t srcId, uint32_t dstId, UnitParty& talker, UnitParty& listener) const
{
    if (srcId == 0U) {
        return false;
    }

    // a party with no address here is named by 0 or by its home Unit ID, as a voice channel's permit accepts it
    const auto names = [](const UnitParty& party, uint32_t id) {
        return id == party.address || (party.address == 0U && id == party.suid.unitId);
    };

    std::lock_guard<std::mutex> lock(m_mutex);
    for (const Call& call : m_calls) {
        if (call.state != State::CONNECTED || call.grantOwner == 0U) {
            continue;
        }

        if (call.caller.address == srcId && names(call.called, dstId)) {
            talker = call.caller;
            listener = call.called;
            return true;
        }

        if (call.called.address == srcId && names(call.caller, dstId)) {
            talker = call.called;
            listener = call.caller;
            return true;
        }
    }

    return false;
}

/* Tests whether a call holds the grant or reservation kept under an address here. */

bool UnitCallControl::holdsGrant(uint32_t grantOwner) const
{
    if (grantOwner == 0U) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    return std::any_of(m_calls.begin(), m_calls.end(), [&](const Call& call) { return call.grantOwner == grantOwner; });
}

/* Finds the listener of a granted call from the bare home Unit ID the FNE names a listener of another system by. */

bool UnitCallControl::grantedListener(const SUID& talker, uint32_t unitId, UnitParty& listener) const
{
    if (unitId == 0U) {
        return false;
    }

    const auto names = [&](const UnitParty& party) {
        return party.foreign && party.address != 0U && party.suid.unitId == unitId;
    };

    std::lock_guard<std::mutex> lock(m_mutex);
    for (const Call& call : m_calls) {
        if (call.state != State::CONNECTED || call.grantOwner == 0U) {
            continue;
        }

        if (call.caller.suid == talker && names(call.called)) {
            listener = call.called;
            return true;
        }

        if (call.called.suid == talker && names(call.caller)) {
            listener = call.caller;
            return true;
        }
    }

    return false;
}

/* Finds both parties of a unit-to-unit voice service request from RF. */

bool UnitCallControl::requestParties(lc::TSBK* tsbk, uint32_t srcId, uint32_t dstId, bool extended, UnitParty& caller,
    UnitParty& called) const
{
    assert(tsbk != nullptr);

    // an abbreviated request names the target by its address here; an extended request by its full
    //  identity, which is a roaming SU's WUID here when that SU is registered at this site
    bool calledKnown = false;
    if (extended) {
        SUID target;
        target.netId = tsbk->getNetId();
        target.sysId = tsbk->getSysId();
        target.unitId = dstId;
        calledKnown = m_p25->homeUnitParty(target, called);
    }
    else {
        calledKnown = m_p25->airUnitParty(dstId, called);
    }

    return m_p25->airUnitParty(srcId, caller) && calledKnown;
}

/* Finds both parties of a unit-to-unit answer response from RF. */

bool UnitCallControl::answerParties(lc::TSBK* tsbk, uint32_t srcId, uint32_t dstId, bool extended, UnitParty& answerer,
    UnitParty& caller) const
{
    assert(tsbk != nullptr);

    // the answering unit is the source; an abbreviated response names the calling unit by its address
    //  here and an extended response by its full identity
    bool callerKnown = false;
    if (extended) {
        SUID target;
        target.netId = tsbk->getNetId();
        target.sysId = tsbk->getSysId();
        target.unitId = dstId;
        callerKnown = m_p25->homeUnitParty(target, caller);
    }
    else if (dstId == 0U) {
        // a calling unit with no address here is the one this unit was asked to answer
        callerKnown = pendingCaller(srcId, caller);
    }
    else {
        callerKnown = m_p25->airUnitParty(dstId, caller);
    }

    return m_p25->airUnitParty(srcId, answerer) && callerKnown;
}

/* Chooses the grant table key and the parties of a voice channel grant. */

bool UnitCallControl::grantParties(uint32_t srcId, uint32_t dstId, bool grp, bool telInt, const UnitParty* srcParty,
    const UnitParty* dstParty, uint32_t& grantSrcId, uint32_t& grantDstId, bool& remoteParty)
{
    // a unit-to-unit grant with a roaming or foreign unit (made only by unit call control); a foreign unit with no
    //  address here takes part as 0 and the grant is then held under the other unit's address
    const bool unitParties = !grp && !telInt && srcParty != nullptr && dstParty != nullptr && !UnitParty::isPlainPair(*srcParty, *dstParty);
    remoteParty = unitParties && (srcParty->address == 0U || dstParty->address == 0U);

    grantDstId = (unitParties && dstId == 0U) ? srcId : dstId;
    grantSrcId = (unitParties && dstId == 0U) ? 0U : srcId;
    return unitParties;
}

/* Processes a cancel service request for unit-to-unit service from RF. */

bool UnitCallControl::processCancel(uint32_t srcId)
{
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = findByAddress(srcId);
        if (it == m_calls.end()) {
            return false;
        }

        LogInfoEx(LOG_RF, "P25 ROAMING CALL, cancelled by unit %u, callId = %08X", srcId, it->callId);

        // A called serving record that has not answered its setup yet (the called unit alerted or waiting for a
        //  channel) answers it refused: the called SU refused the call (BACA 6.5.2.4(7)(b)), which the calling side
        //  airs as a target unit refusal. Once answered, or for the calling side, the call is released.
        const bool unanswered = it->role == CallRole::CALLED_SERVING && (it->state == State::AWAIT_ANSWER || it->state == State::WAIT_RF);
        if (unanswered) {
            sendResult(actions, *it, CallResult::VCE_CALLED_SU_REFUSE_CALL);
        }
        else {
            const bool setup = it->role == CallRole::CALLING_SERVING && it->state != State::CONNECTED;
            sendRelease(actions, *it, setup ? CallReleaseReason::CANCEL : CallReleaseReason::NORMAL);
        }

        erase(actions, it);
    }

    runActions(actions);
    return true;
}

/* Processes a call control message received from the FNE. */

void UnitCallControl::processNetwork(uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    if (data == nullptr || length == 0U) {
        return;
    }

    // a version this build does not implement: a request is answered GEN_PROC_UNSUPPORTED, a response is dropped
    if (!P25Roaming::knownVersion(data[0U])) {
        uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
        const uint32_t len = P25Roaming::encodeVersionReject(subFunc, data, length, buffer, sizeof(buffer));
        if (len > 0U) {
            LogWarning(LOG_NET, "P25 ROAMING CALL, unsupported version = %u, subFunc = $%02X, answered GEN_PROC_UNSUPPORTED", (uint32_t)data[0U], subFunc);
            if (m_p25->m_network != nullptr) {
                m_p25->m_network->writeRoaming(NET_SUBFUNC::ROAM_GEN_RSP, buffer, len);
            }
        }
        else {
            LogWarning(LOG_NET, "P25 ROAMING CALL, unsupported version = %u, subFunc = $%02X, len = %u, dropped", (uint32_t)data[0U], subFunc, length);
        }

        return;
    }

    // a general response rejecting one of our call control messages
    if (subFunc == NET_SUBFUNC::ROAM_GEN_RSP) {
        RoamingMessage gen;
        if (P25Roaming::decode(subFunc, data, length, gen) != RoamDecode::OK) {
            LogWarning(LOG_NET, "P25 ROAMING CALL, malformed general response, dropped");
            return;
        }

        ActionList actions;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            handleRejected(actions, gen.txnId, gen.rejectedSubFunc);
        }

        runActions(actions);
        return;
    }

    CallMessage msg;
    const RoamDecode::E status = P25RoamingCall::decode(subFunc, data, length, msg);
    if (status != RoamDecode::OK) {
        LogWarning(LOG_NET, "P25 ROAMING CALL, malformed or unsupported subFunc = $%02X, len = %u, status = %u, dropped", subFunc, length,
            (uint32_t)status);
        return;
    }

    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // An acknowledgement stops the retransmission it answers: a CALL_RELEASE_ACK repeats the release it
        //  acknowledges, and a CALL_CONFIRM naming the segment and call of a failure this host retransmits acknowledges
        //  that failure (BACA 6.4.4.1.2, and the ACK of a final failure response under the INVITE rule BACA invokes).
        //  Any other CALL_CONFIRM confirms a success.
        uint8_t rspSubFunc = 0U;
        std::vector<uint8_t> rsp;
        if (subFunc == NET_SUBFUNC::ROAM_CALL_RELEASE_ACK) {
            m_acks.acknowledge(0U, NET_SUBFUNC::ROAM_CALL_RELEASE, data, length, ROAM_ACK_MATCH_FIRST, length);
        }
        else if (subFunc == NET_SUBFUNC::ROAM_CALL_CONFIRM &&
            m_acks.acknowledge(0U, NET_SUBFUNC::ROAM_CALL_RESULT, data, length, ROAM_ACK_MATCH_FIRST, MSG_ROAM_CALL_IDENTITY_LEN)) {
            LogInfoEx(LOG_NET, "P25 ROAMING CALL, failure acknowledged, callId = %08X", msg.callId);
        }
        // a retransmitted CALL_SETUP whose record is gone gets the answer the first copy got, or nothing when the call
        //  has ended since, and a retransmitted CALL_RELEASE gets its acknowledgement again: neither changes anything a
        //  second time
        else if ((subFunc == NET_SUBFUNC::ROAM_CALL_SETUP || subFunc == NET_SUBFUNC::ROAM_CALL_RELEASE) &&
            m_answers.find(0U, subFunc, data, length, m_nowMs, rspSubFunc, rsp)) {
            if (!rsp.empty()) {
                LogInfoEx(LOG_NET, "P25 ROAMING CALL, retransmitted %s, callId = %08X, answered again",
                    (subFunc == NET_SUBFUNC::ROAM_CALL_SETUP) ? "setup" : "release", msg.callId);
                queueBytes(actions, rspSubFunc, rsp);
            }
        }
        else {
            switch (subFunc) {
            case NET_SUBFUNC::ROAM_CALL_SETUP:
                m_request.assign(data, data + length);
                handleSetup(actions, msg);
                m_request.clear();
                break;
            case NET_SUBFUNC::ROAM_CALL_PROGRESS:
                handleProgress(actions, msg);
                break;
            case NET_SUBFUNC::ROAM_CALL_RESULT:
                handleResult(actions, msg);

                // every copy of a failure is acknowledged with the same CALL_CONFIRM, whether or not it still names a
                //  call here; a success is confirmed once this host holds RF instead
                if (msg.result != CallResult::SUCCESS) {
                    CallMessage ack = msg;
                    ack.subFunc = NET_SUBFUNC::ROAM_CALL_CONFIRM;
                    ack.hopCount = ROAM_DEFAULT_HOP_COUNT;
                    ack.flags = 0U;
                    queueSend(actions, ack);
                }
                break;
            case NET_SUBFUNC::ROAM_CALL_CONFIRM:
                handleConfirm(actions, msg);
                break;
            case NET_SUBFUNC::ROAM_CALL_RELEASE:
            {
                // a release is acknowledged with its own octets, also one that names no call here (as the 481 answer
                //  to a BYE outside any dialog, BACA Annex A); a copy gets the same acknowledgement from the cache
                const std::vector<uint8_t> ack(data, data + length);
                queueBytes(actions, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK, ack);
                handleRelease(actions, msg);
                m_answers.store(0U, subFunc, ack, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK, ack.data(), (uint32_t)ack.size(), m_nowMs);
            }
            break;
            default:
                break;
            }
        }
    }

    runActions(actions);
}

/* Notifies the class that a unit-to-unit grant or channel reservation was released. */

void UnitCallControl::grantReleased(uint32_t dstId)
{
    if (dstId == 0U) {
        return;
    }

    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto it = m_calls.begin(); it != m_calls.end(); ) {
            if (it->grantOwner != dstId) {
                ++it;
                continue;
            }

            // the call ends with its voice channel; a reservation that lapsed before the confirm ends the setup
            LogInfoEx(LOG_RF, "P25 ROAMING CALL, voice channel released, callId = %08X", it->callId);
            sendRelease(actions, *it, (it->state == State::CONNECTED) ? CallReleaseReason::NORMAL : CallReleaseReason::NO_RESPONSE);
            it = m_calls.erase(it);
        }
    }

    runActions(actions);
}

/* Updates the call timers by the passed number of milliseconds. */

void UnitCallControl::clock(uint32_t ms)
{
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_nowMs += ms;

        // A setup is retransmitted unchanged until answered, and a success until it is confirmed (the INVITE and 2xx
        //  rules BACA invokes), within the call's own setup and confirm timers; a release, and a failure that followed
        //  a provisional answer, are retransmitted until acknowledged, within the host transaction time.
        if (negotiated()) {
            for (Call& call : m_calls) {
                if (call.resend.due(m_nowMs)) {
                    const bool answering = call.role == CallRole::CALLED_SERVING || call.inCallRoaming;
                    if (!answering && call.state == State::SETUP_SENT && !call.setup.empty()) {
                        queueBytes(actions, NET_SUBFUNC::ROAM_CALL_SETUP, call.setup);
                    }
                    else if (answering && call.state == State::AWAIT_CONFIRM && call.answerSubFunc == NET_SUBFUNC::ROAM_CALL_RESULT) {
                        queueBytes(actions, call.answerSubFunc, call.answer);
                    }
                    else {
                        call.resend.stop();
                    }
                }
            }

            for (const P25RoamingAckList::Repeat& repeat : m_acks.due(m_nowMs)) {
                queueBytes(actions, repeat.subFunc, repeat.bytes);
            }
        }

        m_answers.expire(m_nowMs);

        for (size_t i = 0U; i < m_calls.size(); ) {
            auto it = m_calls.begin() + i;
            it->timer.clock(ms);

            // a call waiting for a voice channel takes one as soon as one is free
            if (it->state == State::WAIT_RF && !it->timer.hasExpired() && m_p25->m_affiliations->rfCh()->isRFChAvailable()) {
                const size_t before = m_calls.size();
                advanceRf(actions, it);
                if (m_calls.size() == before) {
                    i++;
                }
                continue;
            }

            if (!it->timer.isRunning() || !it->timer.hasExpired()) {
                i++;
                continue;
            }

            LogWarning(LOG_RF, "P25 ROAMING CALL, timer expired, state = %u, callId = %08X", (uint32_t)it->state, it->callId);
            switch (it->state) {
            case State::SETUP_SENT:
                denyCaller(actions, it->caller.address, ReasonCode::DENY_CALL_TIMEOUT);
                sendRelease(actions, *it, CallReleaseReason::CANCEL);
                break;
            case State::AWAIT_ANSWER:
                // no answer from the called unit (BACA 6.5.2.4)
                sendResult(actions, *it, CallResult::VCE_CALLED_SU_BUSY);
                break;
            case State::WAIT_RF:
                // a record that answers a setup (called serving, or an in-call roaming segment) fails it with no RF
                //  (BACA 6.5.2.4(10), 6.5.3.1(4))
                if (it->role == CallRole::CALLING_SERVING && !it->inCallRoaming) {
                    denyCaller(actions, it->caller.address, ReasonCode::DENY_NO_RF_RSRC_AVAIL);
                    sendRelease(actions, *it, CallReleaseReason::CANCEL);
                }
                else {
                    sendResult(actions, *it, CallResult::VCE_NO_RF);
                }
                break;
            case State::AWAIT_CONFIRM:
                sendRelease(actions, *it, CallReleaseReason::NO_RESPONSE);
                break;
            default:
                break;
            }

            erase(actions, it);
        }
    }

    runActions(actions);
}

/* Forgets every call without signaling. */

void UnitCallControl::reset()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_calls.clear();
    m_answers.eraseLink(0U);
    m_acks.eraseLink(0U);
}

/* Gets the number of calls held. */

size_t UnitCallControl::callCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_calls.size();
}

/* Processes a unit-to-unit voice service request from RF between two own units named by their addresses. */

void UnitCallControl::processAvailabilityRequest(const UnitParty& caller, const UnitParty& called, uint8_t serviceOptions, uint8_t mfId)
{
    const uint32_t srcId = caller.address;
    const uint32_t calledId = called.address;

    // a roamer of this system and one of its units are both named here by their addresses; a request between them
    //  during a call set up by unit call control belongs to that call, whose signalling between systems is carried
    //  by call control, so it must not continue on the path below and go to the network as a trunking block
    if (processHeldRequest(caller, called)) {
        return;
    }

    if (m_p25->m_affiliations->isU2UGranted(caller.address, called.address)) {
        // control-channel continuation of an active message-trunked U2U call;
        // address the existing assignment to the requesting SU and do not
        // restart target availability checking
        m_p25->m_control->clearMFId(srcId, calledId, TSBKO::IOSP_UU_VCH);
        m_p25->m_control->clearMFId(calledId, srcId, TSBKO::IOSP_UU_VCH);
        for (const UnitParty* first : { &caller, &called }) {
            auto transactionIt = findU2UTransaction(*first, (first == &caller) ? called : caller);
            if (transactionIt != m_u2uAvailabilityTransactions.end()) {
                m_u2uAvailabilityTransactions.erase(transactionIt);
            }
        }

        // TIA-102.AABD-B 4.2.1.2.2 and 7.3.6: the requesting SU
        // is first to talk and therefore occupies the grant source field
        requestU2UGrant(caller, called, serviceOptions, srcId);
        return;
    }

    if (m_p25->m_control->m_unitToUnitAvailCheck) {
        startU2UAvailabilityTransaction(caller, called, serviceOptions, true, true, mfId);
        m_p25->m_control->writeRF_TSDU_UU_Ans_Req(caller, called, serviceOptions, false);
    }
    else {
        // some SUs use manual-answer signaling even when the FNE grants an unchecked
        // U2U request immediately; retain correlation state so a later PROCEED can
        // reissue a grant that expired while the called unit was ringing
        startU2UAvailabilityTransaction(caller, called, serviceOptions, true, false, mfId);
        requestU2UGrant(caller, called, serviceOptions, 0U);
    }
}

/* Applies a unit-to-unit answer response to the pending availability transaction between the units. */

UnitCallControl::AvailabilityAnswer UnitCallControl::processAvailabilityAnswer(const UnitParty& answerer, const UnitParty& caller,
    uint8_t response, bool noNet, bool grantRecordedCaller)
{
    // look up the pending unit-to-unit availability transaction for these two units
    auto transactionIt = findU2UTransaction(caller, answerer);
    if (transactionIt == m_u2uAvailabilityTransactions.end()) {
        return AvailabilityAnswer::NO_TRANSACTION;
    }

    // retrieve the pending transaction for this unit-to-unit request
    U2UAvailabilityTransaction& transaction = *transactionIt;
    if (transaction.responseTimer.hasExpired()) {
        m_p25->m_control->clearMFId(transaction.callerId, transaction.calledId, TSBKO::IOSP_UU_VCH);
        m_u2uAvailabilityTransactions.erase(transactionIt);
        return AvailabilityAnswer::EXPIRED;
    }

    const uint8_t previousMFId = m_p25->m_control->m_lastMFID;
    m_p25->m_control->m_lastMFID = m_p25->m_control->transactionMFId(transaction.callerId, transaction.calledId,
        TSBKO::IOSP_UU_VCH, previousMFId);

    // handle the response for the unit-to-unit availability request
    AvailabilityAnswer outcome = AvailabilityAnswer::HANDLED;
    if (response == ResponseCode::ANS_PROCEED) {
        // select the answering unit as first talker and address the grant
        // to the original caller so both subscribers follow the assignment
        requestU2UGrant(answerer, grantRecordedCaller ? transaction.caller : caller, transaction.serviceOptions, answerer.address);

        m_p25->m_control->clearMFId(transaction.callerId, transaction.calledId, TSBKO::IOSP_UU_VCH);
        m_u2uAvailabilityTransactions.erase(transactionIt);
    }
    else if (response == ResponseCode::ANS_DENY) {
        // handle the denial response for the unit-to-unit availability request
        m_p25->m_control->writeRF_TSDU_Deny(answerer.address, caller.address, ReasonCode::DENY_TGT_UNIT_REFUSED, TSBKO::IOSP_UU_ANS,
            false, false, noNet);
        m_p25->m_control->clearMFId(transaction.callerId, transaction.calledId, TSBKO::IOSP_UU_VCH);
        m_u2uAvailabilityTransactions.erase(transactionIt);
    }
    else if (response == ResponseCode::ANS_WAIT) {
        // handle the wait response for the unit-to-unit availability request
        m_p25->m_control->writeRF_TSDU_Queue(answerer.address, caller.address, ReasonCode::QUE_TGT_UNIT_QUEUED, TSBKO::IOSP_UU_ANS,
            false, false, noNet);
        transaction.state = U2UAvailabilityState::WAITING;
        transaction.responseTimer.start();
    }
    else {
        outcome = AvailabilityAnswer::INVALID_RESPONSE;
    }

    m_p25->m_control->m_lastMFID = previousMFId;
    return outcome;
}

/* Starts or replaces a pending U2U availability transaction. */

void UnitCallControl::startU2UAvailabilityTransaction(const UnitParty& caller, const UnitParty& called, uint8_t serviceOptions,
    bool originatingSite, bool answerRequired, uint8_t mfId)
{
    // remove any existing transactions involving either unit before starting a new one
    for (auto it = m_u2uAvailabilityTransactions.begin(); it != m_u2uAvailabilityTransactions.end(); ) {
        if (it->caller.suid == caller.suid || it->caller.suid == called.suid ||
            it->called.suid == caller.suid || it->called.suid == called.suid) {
            m_p25->m_control->clearMFId(it->callerId, it->calledId, TSBKO::IOSP_UU_VCH);
            it = m_u2uAvailabilityTransactions.erase(it);
        }
        else {
            ++it;
        }
    }

    m_u2uAvailabilityTransactions.emplace_back(caller, called, serviceOptions, originatingSite, answerRequired,
        U2U_AVAILABILITY_TIMER_TIMEOUT);

    m_p25->m_control->storeMFId(caller.address, called.address, TSBKO::IOSP_UU_VCH, mfId, U2U_AVAILABILITY_TIMER_TIMEOUT);
}

/* Removes every pending U2U availability transaction in which a unit takes part. */

void UnitCallControl::cancelU2UAvailabilityTransactions(uint32_t srcId)
{
    for (auto it = m_u2uAvailabilityTransactions.begin(); it != m_u2uAvailabilityTransactions.end(); ) {
        if (it->callerId == srcId || it->calledId == srcId) {
            m_p25->m_control->clearMFId(it->callerId, it->calledId, TSBKO::IOSP_UU_VCH);
            it = m_u2uAvailabilityTransactions.erase(it);
        }
        else {
            ++it;
        }
    }
}

/* Updates and expires pending unit-to-unit availability transactions. */

void UnitCallControl::clockU2UAvailabilityTransactions(uint32_t ms)
{
    // update and expire pending unit-to-unit availability transactions based on the response timer
    for (auto it = m_u2uAvailabilityTransactions.begin(); it != m_u2uAvailabilityTransactions.end(); ) {
        it->responseTimer.clock(ms);
        if (it->responseTimer.isRunning() && it->responseTimer.hasExpired()) {
            if (it->answerRequired) {
                LogWarning(LOG_RF, P25_TSDU_STR ", unit-to-unit availability response expired, srcId = %u, dstId = %u", it->callerId, it->calledId);
            }

            // if the transaction requires an answer and originated from a site, send a deny response to the called ID;
            //  a deny naming a roaming SU's WUID stays at this site
            if (it->answerRequired && it->originatingSite) {
                const uint8_t previousMFId = m_p25->m_control->m_lastMFID;
                m_p25->m_control->m_lastMFID = m_p25->m_control->transactionMFId(it->callerId, it->calledId,
                    TSBKO::IOSP_UU_VCH, previousMFId);
                m_p25->m_control->writeRF_TSDU_Deny(it->calledId, it->callerId, ReasonCode::DENY_TGT_UNIT_REFUSED, TSBKO::IOSP_UU_VCH,
                    false, false, !UnitParty::isPlainPair(it->caller, it->called));
                m_p25->m_control->m_lastMFID = previousMFId;
            }

            m_p25->m_control->clearMFId(it->callerId, it->calledId, TSBKO::IOSP_UU_VCH);
            it = m_u2uAvailabilityTransactions.erase(it);
        }
        else {
            ++it;
        }
    }
}

/* Clears all pending unit-to-unit availability transactions. */

void UnitCallControl::resetU2UAvailabilityTransactions()
{
    m_u2uAvailabilityTransactions.clear();
    m_p25->m_control->clearMFIds(TSBKO::IOSP_UU_VCH);
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Tests whether unit call control is negotiated with the FNE. */

bool UnitCallControl::negotiated() const
{
    return m_p25->m_network != nullptr && m_p25->m_network->isP25RoamingActive() && m_p25->m_network->isMasterP25UnitCall();
}

/* Answers a unit-to-unit request between the parties of a call already held. */

bool UnitCallControl::processHeldRequest(const UnitParty& caller, const UnitParty& called)
{
    ActionList actions;
    std::unique_lock<std::mutex> lock(m_mutex);

    // a repeat during setup is acknowledged again, and a request during an established call reuses its voice channel
    //  with the requesting unit talking; the grant, acknowledgement and deny stay off the network
    for (auto it = m_calls.begin(); it != m_calls.end(); ++it) {
        const bool forward = it->caller.suid == caller.suid && it->called.suid == called.suid;
        const bool reverse = it->caller.suid == called.suid && it->called.suid == caller.suid;
        if (!forward && !reverse) {
            continue;
        }

        if (it->state == State::CONNECTED && it->grantOwner != 0U && m_p25->m_affiliations->isGranted(it->grantOwner)) {
            const UnitParty talker = caller;
            const UnitParty other = forward ? it->called : it->caller;
            const uint8_t grantOptions = it->serviceOptions;
            lock.unlock();
            m_p25->m_control->writeRF_TSDU_Grant(talker.address, other.address, grantOptions, false, true, false, 0U, false, 0U,
                &talker, &other);
            return true;
        }

        if (forward && it->role == CallRole::CALLING_SERVING && it->state != State::CONNECTED) {
            lock.unlock();
            m_p25->m_control->writeRF_TSDU_ACK_FNE(caller.address, TSBKO::IOSP_UU_VCH, false, true);
            return true;
        }

        LogWarning(LOG_RF, "P25 ROAMING CALL, unit-to-unit request while a call between the units is being set up, srcId = %u, callId = %08X",
            caller.address, it->callId);
        denyCaller(actions, caller.address, ReasonCode::DENY_SVC_IN_USE);
        lock.unlock();
        runActions(actions);
        return true;
    }

    return false;
}

/* Allocates a nonzero segment or call ID. */

uint32_t UnitCallControl::allocateId()
{
    m_nextId++;
    if (m_nextId == 0U) {
        m_nextId++;
    }

    return m_nextId;
}

/* Finds the record a received message belongs to. */

std::vector<UnitCallControl::Call>::iterator UnitCallControl::findCall(CallRole::E role, bool fneSegment, const CallMessage& msg)
{
    // the FNE and this host each choose segment IDs, so the same ID may name one segment chosen by each end
    return std::find_if(m_calls.begin(), m_calls.end(), [&](const Call& call) {
        const bool chosenByFne = call.role == CallRole::CALLED_SERVING || call.inCallRoaming;
        return call.role == role && chosenByFne == fneSegment && call.segmentId == msg.segmentId && call.callId == msg.callId &&
            call.origin == msg.origin && call.caller.suid == msg.calling && call.called.suid == msg.called;
    });
}

/* Finds a record by its serial number. */

std::vector<UnitCallControl::Call>::iterator UnitCallControl::findBySerial(uint32_t serial)
{
    return std::find_if(m_calls.begin(), m_calls.end(), [serial](const Call& call) { return call.serial == serial; });
}

/* Finds a record in which a unit takes part by its address here. */

std::vector<UnitCallControl::Call>::iterator UnitCallControl::findByAddress(uint32_t address)
{
    if (address == 0U) {
        return m_calls.end();
    }

    return std::find_if(m_calls.begin(), m_calls.end(), [&](const Call& call) {
        return call.caller.address == address || call.called.address == address;
    });
}

/* Builds a message naming a record's call. */

CallMessage UnitCallControl::messageFor(const Call& call, uint8_t subFunc)
{
    CallMessage msg;
    msg.subFunc = subFunc;
    msg.segmentId = call.segmentId;
    msg.callId = call.callId;
    msg.origin = call.origin;
    msg.calling = call.caller.suid;
    msg.called = call.called.suid;
    return msg;
}

/* Encodes and sends a call control message to the FNE. */

bool UnitCallControl::send(const CallMessage& msg)
{
    std::vector<uint8_t> bytes;
    return encode(msg, bytes) && sendBytes(msg.subFunc, bytes);
}

/* Encodes a call control message in the version negotiated on the link. */

bool UnitCallControl::encode(const CallMessage& msg, std::vector<uint8_t>& bytes) const
{
    CallMessage out = msg;
    out.version = m_p25->roamingVersion();

    uint8_t buffer[MSG_ROAM_CALL_MAX_LEN];
    const uint32_t len = P25RoamingCall::encode(out, buffer, MSG_ROAM_CALL_MAX_LEN);
    if (len == 0U) {
        LogError(LOG_NET, "P25 ROAMING CALL, subFunc = $%02X could not be encoded, callId = %08X", msg.subFunc, msg.callId);
        bytes.clear();
        return false;
    }

    bytes.assign(buffer, buffer + len);
    return true;
}

/* Sends an encoded call control message to the FNE. */

bool UnitCallControl::sendBytes(uint8_t subFunc, const std::vector<uint8_t>& bytes)
{
    if (m_p25->m_network == nullptr || bytes.empty()) {
        return false;
    }

    return m_p25->m_network->writeRoaming((NET_SUBFUNC::ENUM)subFunc, bytes.data(), (uint32_t)bytes.size());
}

/* Queues an encoded call control message to be sent once the mutex is released. */

void UnitCallControl::queueBytes(ActionList& actions, uint8_t subFunc, const std::vector<uint8_t>& bytes)
{
    actions.push_back([this, subFunc, bytes]() { sendBytes(subFunc, bytes); });
}

/* Queues the answer of a record that answers a setup and keeps it. */

void UnitCallControl::answerSetup(ActionList& actions, Call& call, const CallMessage& msg)
{
    std::vector<uint8_t> bytes;
    if (!encode(msg, bytes)) {
        return;
    }

    // a provisional answer never replaces the final one; a success is retransmitted until confirmed
    if (msg.subFunc == NET_SUBFUNC::ROAM_CALL_RESULT || call.answerSubFunc != NET_SUBFUNC::ROAM_CALL_RESULT) {
        call.answerSubFunc = msg.subFunc;
        call.answer = bytes;
    }

    if (msg.subFunc == NET_SUBFUNC::ROAM_CALL_RESULT && msg.result == CallResult::SUCCESS) {
        call.resend.start(m_nowMs);
    }

    queueBytes(actions, msg.subFunc, bytes);
}

/* Queues a call control message to be sent once the mutex is released. */

void UnitCallControl::queueSend(ActionList& actions, const CallMessage& msg)
{
    actions.push_back([this, msg]() { send(msg); });
}

/* Queues CALL_RESULT for a record that answers a setup. */

void UnitCallControl::sendResult(ActionList& actions, Call& call, uint8_t result)
{
    CallMessage msg = messageFor(call, NET_SUBFUNC::ROAM_CALL_RESULT);
    msg.result = result;
    if (result == CallResult::SUCCESS) {
        // half duplex only (see halfDuplex()): the answer never states full duplex, and the grant airs the duplex
        //  service option clear
        msg.flags = (uint8_t)(ROAM_CALL_FLAG_RF_AVAILABLE | (call.flags & ROAM_CALL_FLAG_PROTECTED));
        msg.initialTx = call.initialTx;
        answerSetup(actions, call, msg);
        return;
    }

    LogInfoEx(LOG_NET, "P25 ROAMING CALL, called serving answers result = $%02X, callId = %08X", result, call.callId);

    std::vector<uint8_t> bytes;
    if (!encode(msg, bytes)) {
        return;
    }

    // A retransmission of the setup gets this failure again. After a provisional answer the calling side no longer
    //  retransmits its setup, so the failure itself is retransmitted until a CALL_CONFIRM acknowledges it.
    if (!call.setup.empty()) {
        m_answers.store(0U, NET_SUBFUNC::ROAM_CALL_SETUP, call.setup, msg.subFunc, bytes.data(), (uint32_t)bytes.size(), m_nowMs);
    }
    if (call.answerSubFunc == NET_SUBFUNC::ROAM_CALL_PROGRESS) {
        m_acks.add(0U, msg.subFunc, bytes.data(), (uint32_t)bytes.size(), m_nowMs, ROAM_DEFAULT_HOME_TIMEOUT_MS);
    }

    call.answerSubFunc = msg.subFunc;
    call.answer = bytes;
    call.resend.stop();
    queueBytes(actions, msg.subFunc, bytes);
}

/* Queues CALL_RELEASE for a record in the direction its role releases toward. */

void UnitCallControl::sendRelease(ActionList& actions, const Call& call, uint8_t reason)
{
    CallMessage msg = messageFor(call, NET_SUBFUNC::ROAM_CALL_RELEASE);
    msg.direction = (call.role == CallRole::CALLING_SERVING) ? CallReleaseDir::TOWARD_CALLED : CallReleaseDir::TOWARD_CALLING;
    msg.reason = reason;

    std::vector<uint8_t> bytes;
    if (!encode(msg, bytes)) {
        return;
    }

    // a release is retransmitted until its CALL_RELEASE_ACK arrives, within the host transaction time (BACA 6.4.4.1.1)
    m_acks.add(0U, msg.subFunc, bytes.data(), (uint32_t)bytes.size(), m_nowMs, ROAM_DEFAULT_HOME_TIMEOUT_MS);
    queueBytes(actions, msg.subFunc, bytes);
}

/* Answers a retransmitted CALL_SETUP for a record already held. */

void UnitCallControl::repeatedSetup(ActionList& actions, std::vector<Call>::iterator it)
{
    // another setup reusing the segment, or one not answered yet, is ignored
    if (it->setup != m_request || it->answer.empty()) {
        return;
    }

    LogInfoEx(LOG_NET, "P25 ROAMING CALL, retransmitted setup, callId = %08X, answered again", it->callId);
    queueBytes(actions, it->answerSubFunc, it->answer);
}

/* Queues a deny response to the calling unit of a calling serving record. */

void UnitCallControl::denyCaller(ActionList& actions, uint32_t callerId, uint8_t reason)
{
    if (callerId == 0U) {
        return;
    }

    // the target is not named: TIA-102.AABC-D gives the additional information as zero when the units are not both
    //  at home
    actions.push_back([this, callerId, reason]() {
        m_p25->m_control->writeRF_TSDU_Deny(callerId, 0U, reason, TSBKO::IOSP_UU_VCH, false, false, true);
    });
}

/* Gets the talking and listening parties of a call by its initial transmitter. */

void UnitCallControl::grantOrder(const Call& call, const UnitParty*& talker, const UnitParty*& listener)
{
    // the grant source is first to talk (TIA-102.AABD-B 7.3.6)
    if (call.initialTx == CallInitialTx::CALLED) {
        talker = &call.called;
        listener = &call.caller;
    }
    else {
        talker = &call.caller;
        listener = &call.called;
    }
}

/* Reserves a voice channel for a call, or finds the one already held for it. */

bool UnitCallControl::reserve(Call& call, uint32_t timeoutSeconds)
{
    if (call.grantOwner != 0U && m_p25->m_affiliations->isGranted(call.grantOwner)) {
        return true;
    }

    const UnitParty* talker = nullptr;
    const UnitParty* listener = nullptr;
    grantOrder(call, talker, listener);

    // a grant with a unit that has no address here is held under the other unit's address
    const uint32_t owner = (listener->address != 0U) ? listener->address : talker->address;
    const uint32_t source = (listener->address != 0U) ? talker->address : 0U;
    if (owner == 0U) {
        return false;
    }

    // both serving roles of one call at this host share one voice channel
    const uint32_t existing = m_p25->m_affiliations->getU2UGrantOwner(talker->address, listener->address);
    if (existing != 0U) {
        for (const Call& other : m_calls) {
            if (&other != &call && other.callId == call.callId && other.origin == call.origin && other.grantOwner == existing) {
                call.grantOwner = existing;
                return true;
            }
        }

        return false;
    }

    if (!m_p25->m_affiliations->rfCh()->isRFChAvailable()) {
        return false;
    }

    if (!m_p25->m_affiliations->grantCh(owner, source, timeoutSeconds, false, false)) {
        return false;
    }

    m_p25->m_siteData.setChCnt(m_p25->m_affiliations->rfCh()->rfChSize() + m_p25->m_affiliations->getGrantedRFChCnt());
    call.grantOwner = owner;
    return true;
}

/* Queues the grant of the reserved voice channel on air. */

void UnitCallControl::queueGrant(ActionList& actions, const Call& call)
{
    const UnitParty* talker = nullptr;
    const UnitParty* listener = nullptr;
    grantOrder(call, talker, listener);

    // the parties are copied: the record may move or go while the mutex is released
    const UnitParty src = *talker;
    const UnitParty dst = *listener;
    const uint8_t serviceOptions = call.serviceOptions;
    const uint32_t serial = call.serial;
    actions.push_back([this, src, dst, serviceOptions, serial]() {
        // the grant uses the held channel and stays off the network; the FNE learns of the call by call control
        const bool aired = m_p25->m_control->writeRF_TSDU_Grant(src.address, dst.address, serviceOptions, false, true, true, 0U, false, 0U,
            &src, &dst);

        // a record ended while the grant was aired keeps nothing to apply
        ActionList next;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto it = findBySerial(serial);
            if (it != m_calls.end()) {
                grantAired(next, it, aired);
            }
        }

        runActions(next);
    });
}

/* Applies the outcome of a grant on air to its record. */

void UnitCallControl::grantAired(ActionList& actions, std::vector<Call>::iterator it, bool aired)
{
    // a calling serving record of this host's own setup confirms with RF available (BACA 6.5.2.1); any other record
    //  was granted on the FNE's confirm
    const bool calling = it->role == CallRole::CALLING_SERVING && !it->inCallRoaming;
    if (!aired) {
        LogWarning(LOG_RF, "P25 ROAMING CALL, voice channel grant failed, callId = %08X", it->callId);
        if (calling) {
            denyCaller(actions, it->caller.address, ReasonCode::DENY_NO_RF_RSRC_AVAIL);
            sendRelease(actions, *it, CallReleaseReason::CANCEL);
        }
        else {
            sendRelease(actions, *it, CallReleaseReason::POLICY);
        }

        erase(actions, it);
        return;
    }

    if (calling) {
        // kept to confirm again a retransmission of the success
        CallMessage msg = messageFor(*it, NET_SUBFUNC::ROAM_CALL_CONFIRM);
        msg.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        if (encode(msg, it->answer)) {
            it->answerSubFunc = msg.subFunc;
            queueBytes(actions, msg.subFunc, it->answer);
        }

        LogInfoEx(LOG_RF, "P25 ROAMING CALL, call established at the calling serving site, callId = %08X", it->callId);
    }
    else {
        LogInfoEx(LOG_RF, "P25 ROAMING CALL, call established at the %s serving site%s, callId = %08X",
            (it->role == CallRole::CALLING_SERVING) ? "calling" : "called", it->inCallRoaming ? " by in-call roaming" : "", it->callId);
    }

    it->state = State::CONNECTED;
    it->timer.stop();
}

/* Queues the release of a record's grant or reservation, if no other record holds it. */

void UnitCallControl::releaseChannel(ActionList& actions, const Call& call)
{
    if (call.grantOwner == 0U || !m_p25->m_affiliations->isGranted(call.grantOwner)) {
        return;
    }

    for (const Call& other : m_calls) {
        if (other.grantOwner == call.grantOwner) {
            return;
        }
    }

    // the release callback re-enters grantReleased(), so it runs once the mutex is released
    const uint32_t grantOwner = call.grantOwner;
    actions.push_back([this, grantOwner]() { m_p25->m_affiliations->releaseGrant(grantOwner, false); });
}

/* Erases a record and queues the release of its channel. */

void UnitCallControl::erase(ActionList& actions, std::vector<Call>::iterator it)
{
    // a retransmission of the setup that made a record changes nothing once the record is gone: it gets the failure
    //  already sent (kept by sendResult()), or nothing when the call ended otherwise
    const bool answering = it->role == CallRole::CALLED_SERVING || it->inCallRoaming;
    if (answering && !it->setup.empty()) {
        uint8_t rspSubFunc = 0U;
        std::vector<uint8_t> rsp;
        if (!m_answers.find(0U, NET_SUBFUNC::ROAM_CALL_SETUP, it->setup.data(), (uint32_t)it->setup.size(), m_nowMs, rspSubFunc, rsp)) {
            m_answers.store(0U, NET_SUBFUNC::ROAM_CALL_SETUP, it->setup, 0U, nullptr, 0U, m_nowMs);
        }
    }

    const Call call = *it;
    m_calls.erase(it);
    releaseChannel(actions, call);
}

/* Handles the voice channel step of a record. */

void UnitCallControl::advanceRf(ActionList& actions, std::vector<Call>::iterator it)
{
    // a called serving record and an in-call roaming record answer the setup; a calling serving record of this
    //  host's own setup grants and confirms
    const bool calling = it->role == CallRole::CALLING_SERVING && !it->inCallRoaming;
    if (reserve(*it, calling ? UNIT_CALL_GRANT_TIMEOUT : UNIT_CALL_RESERVE_TIMEOUT)) {
        if (!calling) {
            // success is answered only with RF in hand (BACA 6.5.2.4, 6.5.3.1(3)); the grant waits for the confirm
            sendResult(actions, *it, CallResult::SUCCESS);
            it->state = State::AWAIT_CONFIRM;
            it->timer.setTimeout(ROAM_CALL_CONFIRM_TIMEOUT_MS / 1000U);
            it->timer.start();
            return;
        }

        // calling serving: grant on air, then confirm with RF available (BACA 6.5.2.1)
        queueGrant(actions, *it);
        return;
    }

    // no voice channel yet: say so once and wait for one; an in-call roaming segment sends no progress (BACA
    //  6.5.3.1(2)), and its SU made no request here to queue
    if (!it->rfWaitSent && !it->inCallRoaming) {
        it->rfWaitSent = true;
        if (calling) {
            const uint32_t callerId = it->caller.address;
            actions.push_back([this, callerId]() {
                m_p25->m_control->writeRF_TSDU_Queue(callerId, 0U, ReasonCode::QUE_CHN_RESOURCE_NOT_AVAIL, TSBKO::IOSP_UU_VCH,
                    false, false, true);
            });
        }
        else {
            CallMessage msg = messageFor(*it, NET_SUBFUNC::ROAM_CALL_PROGRESS);
            msg.progress = CallProgress::NO_RF_AT_CALLED_SERV;
            answerSetup(actions, *it, msg);
        }
    }

    if (it->state != State::WAIT_RF) {
        it->state = State::WAIT_RF;
        it->timer.setTimeout(UNIT_CALL_RF_WAIT_TIMEOUT);
        it->timer.start();
    }
}

/* Handles CALL_SETUP asking this host for the called serving role. */

void UnitCallControl::handleSetup(ActionList& actions, const CallMessage& msg)
{
    // a party of an established call that registered here: its home moves the call to this host in either serving
    //  role (BACA 6.5.3, 6.5.4)
    const bool inCallRoaming = (msg.flags & ROAM_CALL_FLAG_IN_CALL_ROAMING) != 0U;
    if (inCallRoaming && (msg.targetRole == CallRole::CALLED_SERVING || msg.targetRole == CallRole::CALLING_SERVING)) {
        handleInCallSetup(actions, msg);
        return;
    }

    Call call;
    call.role = CallRole::CALLED_SERVING;
    call.segmentId = msg.segmentId;
    call.callId = msg.callId;
    call.origin = msg.origin;
    call.caller.suid = msg.calling;
    call.called.suid = msg.called;
    call.setup = m_request;

    // a repeated setup is answered again, and changes nothing
    auto held = findCall(CallRole::CALLED_SERVING, true, msg);
    if (held != m_calls.end()) {
        repeatedSetup(actions, held);
        return;
    }

    if (msg.targetRole != CallRole::CALLED_SERVING) {
        LogWarning(LOG_NET, "P25 ROAMING CALL, setup for role %u not taken by a host, callId = %08X", msg.targetRole, msg.callId);
        sendResult(actions, call, CallResult::GEN_PROC_UNSUPPORTED);
        return;
    }

    // the called SU must be registered at this site: an own unit by its Unit ID, a roamer by its WUID
    UnitParty called;
    if (!m_p25->homeUnitParty(msg.called, called) || called.address == 0U || !m_p25->m_affiliations->isUnitReg(called.address)) {
        LogWarning(LOG_NET, "P25 ROAMING CALL, called unit $%05X.$%03X.%u not registered at this site, callId = %08X", msg.called.netId,
            msg.called.sysId, msg.called.unitId, msg.callId);
        sendResult(actions, call, CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV);
        return;
    }

    UnitParty caller;
    if (!m_p25->homeUnitParty(msg.calling, caller)) {
        LogWarning(LOG_NET, "P25 ROAMING CALL, calling unit $%05X.$%03X.%u cannot be named here, callId = %08X", msg.calling.netId,
            msg.calling.sysId, msg.calling.unitId, msg.callId);
        sendResult(actions, call, CallResult::GEN_PROC_UNSUPPORTED);
        return;
    }

    // a called unit already in another call, call setup or voice channel is busy (BACA 6.5.2.4)
    bool busy = m_p25->m_affiliations->getU2UGrantOwner(called.address) != 0U ||
        m_p25->m_affiliations->getGrantedBySrcId(called.address) != 0U;
    for (const Call& other : m_calls) {
        if ((other.callId != msg.callId || !(other.origin == msg.origin)) &&
            (other.caller.address == called.address || other.called.address == called.address)) {
            busy = true;
        }
    }

    for (const auto& transaction : m_u2uAvailabilityTransactions) {
        if (transaction.callerId == called.address || transaction.calledId == called.address) {
            busy = true;
        }
    }

    if (busy) {
        LogInfoEx(LOG_NET, "P25 ROAMING CALL, called unit %u busy, callId = %08X", called.address, msg.callId);
        sendResult(actions, call, CallResult::VCE_CALLED_SU_BUSY);
        return;
    }

    call.caller = caller;
    call.called = called;
    call.flags = halfDuplex(msg, "called serving setup");
    call.priority = msg.priority;
    call.serviceOptions = (uint8_t)((msg.serviceOptions & ~LC_SVC_OPT_ENCRYPTION) |
        (((msg.flags & ROAM_CALL_FLAG_PROTECTED) != 0U) ? LC_SVC_OPT_ENCRYPTION : 0U));
    call.initialTx = (msg.initialTx == CallInitialTx::CALLED) ? CallInitialTx::CALLED : CallInitialTx::CALLING;

    LogInfoEx(LOG_NET, "P25 ROAMING CALL, called serving setup, callId = %08X, calling = $%05X.$%03X.%u (address %u), called address = %u, direct = %u",
        call.callId, caller.suid.netId, caller.suid.sysId, caller.suid.unitId, caller.address, called.address,
        (msg.flags & ROAM_CALL_FLAG_DIRECT) != 0U);

    call.serial = ++m_nextSerial;
    m_calls.push_back(call);
    auto it = m_calls.end() - 1;

    // a direct call skips the availability check (BACA 6.5.2.4)
    if ((msg.flags & ROAM_CALL_FLAG_DIRECT) != 0U) {
        advanceRf(actions, it);
        return;
    }

    // a calling unit with no address here is named by its full identity in the extended answer request; the request
    //  stays at this site even when both units have addresses here (a roamer of this system calling one of its units),
    //  because call control carries the call between systems and the FNE drops a trunking block with a roaming party
    const UnitParty ansCaller = it->caller;
    const UnitParty ansCalled = it->called;
    const uint8_t ansOptions = it->serviceOptions;
    actions.push_back([this, ansCaller, ansCalled, ansOptions]() {
        m_p25->m_control->writeRF_TSDU_UU_Ans_Req(ansCaller, ansCalled, ansOptions, true);
    });
    it->state = State::AWAIT_ANSWER;
    it->timer.setTimeout(UNIT_CALL_ANSWER_TIMEOUT);
    it->timer.start();
}

/* Handles an in-call roaming CALL_SETUP. */

void UnitCallControl::handleInCallSetup(ActionList& actions, const CallMessage& msg)
{
    const bool calling = msg.targetRole == CallRole::CALLING_SERVING;

    Call call;
    call.role = calling ? CallRole::CALLING_SERVING : CallRole::CALLED_SERVING;
    call.segmentId = msg.segmentId;
    call.callId = msg.callId;
    call.origin = msg.origin;
    call.caller.suid = msg.calling;
    call.called.suid = msg.called;
    call.inCallRoaming = true;
    call.setup = m_request;

    // a repeated setup is answered again, and changes nothing
    auto held = findCall(call.role, true, msg);
    if (held != m_calls.end()) {
        repeatedSetup(actions, held);
        return;
    }

    // the call runs unit call control on this link; without it negotiated the segment is not taken
    if (!negotiated()) {
        LogWarning(LOG_NET, "P25 ROAMING CALL, in-call roaming setup, unit call control not negotiated with the FNE, callId = %08X", msg.callId);
        sendResult(actions, call, CallResult::GEN_PROC_UNSUPPORTED);
        return;
    }

    // the moving SU must be registered at this site, an own unit by its Unit ID, a roamer by its WUID; the new serving
    //  RFSS registers it before its home moves the call (BACA 6.5.3.1, 6.5.4(1)); the contract names one code for
    //  either role
    const SUID& movingSuid = calling ? msg.calling : msg.called;
    UnitParty moving;
    if (!m_p25->homeUnitParty(movingSuid, moving) || moving.address == 0U || !m_p25->m_affiliations->isUnitReg(moving.address)) {
        LogWarning(LOG_NET, "P25 ROAMING CALL, in-call roaming %s unit $%05X.$%03X.%u not registered at this site, callId = %08X",
            calling ? "calling" : "called", movingSuid.netId, movingSuid.sysId, movingSuid.unitId, msg.callId);
        sendResult(actions, call, CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV);
        return;
    }

    const SUID& otherSuid = calling ? msg.called : msg.calling;
    UnitParty other;
    if (!m_p25->homeUnitParty(otherSuid, other)) {
        LogWarning(LOG_NET, "P25 ROAMING CALL, in-call roaming %s unit $%05X.$%03X.%u cannot be named here, callId = %08X",
            calling ? "called" : "calling", otherSuid.netId, otherSuid.sysId, otherSuid.unitId, msg.callId);
        sendResult(actions, call, CallResult::GEN_PROC_UNSUPPORTED);
        return;
    }

    // the moving call itself does not make its parties busy (a record of it in the other role, or one this host kept
    //  from an earlier visit of the party, shares its voice channel); any other call, grant or availability check of
    //  either party does (BACA 6.5.2.4(7))
    if (busyOutsideCall(msg, moving) || busyOutsideCall(msg, other)) {
        LogInfoEx(LOG_NET, "P25 ROAMING CALL, in-call roaming unit %u busy, callId = %08X", moving.address, msg.callId);
        sendResult(actions, call, CallResult::VCE_CALLED_SU_BUSY);
        return;
    }

    call.caller = calling ? moving : other;
    call.called = calling ? other : moving;
    call.flags = halfDuplex(msg, "in-call roaming setup");
    call.priority = msg.priority;
    call.serviceOptions = (uint8_t)((msg.serviceOptions & ~LC_SVC_OPT_ENCRYPTION) |
        (((msg.flags & ROAM_CALL_FLAG_PROTECTED) != 0U) ? LC_SVC_OPT_ENCRYPTION : 0U));
    call.initialTx = (msg.initialTx == CallInitialTx::CALLED) ? CallInitialTx::CALLED : CallInitialTx::CALLING;

    LogInfoEx(LOG_NET, "P25 ROAMING CALL, in-call roaming setup, %s serving, callId = %08X, %s unit address = %u, initialTx = %u",
        calling ? "calling" : "called", call.callId, calling ? "calling" : "called", moving.address, call.initialTx);

    // no availability check and no progress: the parties are already in the call (BACA 6.5.3.1(2)); success is
    //  answered with a voice channel held
    call.serial = ++m_nextSerial;
    m_calls.push_back(call);
    advanceRf(actions, m_calls.end() - 1);
}

/* Tests whether a party of an in-call roaming setup takes part in anything else at this host. */

bool UnitCallControl::busyOutsideCall(const CallMessage& msg, const UnitParty& party) const
{
    if (party.address == 0U) {
        return false;
    }

    const auto sameCall = [&](const Call& call) { return call.callId == msg.callId && call.origin == msg.origin; };
    const auto heldBySameCall = [&](uint32_t owner) {
        return std::any_of(m_calls.begin(), m_calls.end(), [&](const Call& call) { return sameCall(call) && call.grantOwner == owner; });
    };

    for (const Call& other : m_calls) {
        if (!sameCall(other) && (other.caller.address == party.address || other.called.address == party.address)) {
            return true;
        }
    }

    // a unit-to-unit grant is held under its listener; the talker finds it by its source
    const uint32_t u2uOwner = m_p25->m_affiliations->getU2UGrantOwner(party.address);
    if (u2uOwner != 0U && !heldBySameCall(u2uOwner)) {
        return true;
    }

    const uint32_t sourceOwner = m_p25->m_affiliations->getGrantedBySrcId(party.address);
    if (sourceOwner != 0U && !heldBySameCall(sourceOwner)) {
        return true;
    }

    for (const auto& transaction : m_u2uAvailabilityTransactions) {
        if (transaction.callerId == party.address || transaction.calledId == party.address) {
            return true;
        }
    }

    return false;
}

/* Handles CALL_PROGRESS for a calling serving record. */

void UnitCallControl::handleProgress(ActionList& actions, const CallMessage& msg)
{
    auto it = findCall(CallRole::CALLING_SERVING, false, msg);
    if (it == m_calls.end() || it->state != State::SETUP_SENT) {
        return;
    }

    // a provisional answer ends the retransmission of the setup
    it->resend.stop();

    // ringing: the target unit queued the call; no RF at the called site: channel resources not available
    //  (TIA-102.AABD-B 7.3.2.1, 7.3.5)
    const uint8_t reason = (msg.progress == CallProgress::RINGING) ? ReasonCode::QUE_TGT_UNIT_QUEUED : ReasonCode::QUE_CHN_RESOURCE_NOT_AVAIL;
    const uint32_t callerId = it->caller.address;
    actions.push_back([this, callerId, reason]() {
        m_p25->m_control->writeRF_TSDU_Queue(callerId, 0U, reason, TSBKO::IOSP_UU_VCH, false, false, true);
    });
    it->timer.start();
}

/* Handles CALL_RESULT for a calling serving record. */

void UnitCallControl::handleResult(ActionList& actions, const CallMessage& msg)
{
    auto it = findCall(CallRole::CALLING_SERVING, false, msg);
    if (it == m_calls.end()) {
        return;
    }

    // the called side retransmits a success until confirmed: the confirmation is sent again; while this host still
    //  waits for a voice channel the retransmission is ignored
    if (it->state != State::SETUP_SENT) {
        if (msg.result == CallResult::SUCCESS && it->answerSubFunc == NET_SUBFUNC::ROAM_CALL_CONFIRM) {
            LogInfoEx(LOG_NET, "P25 ROAMING CALL, retransmitted result, callId = %08X, confirmed again", it->callId);
            queueBytes(actions, it->answerSubFunc, it->answer);
        }
        return;
    }

    it->resend.stop();
    if (msg.result != CallResult::SUCCESS || (msg.flags & ROAM_CALL_FLAG_RF_AVAILABLE) == 0U) {
        const uint8_t result = (msg.result != CallResult::SUCCESS) ? msg.result : (uint8_t)CallResult::VCE_NO_RF;
        LogInfoEx(LOG_NET, "P25 ROAMING CALL, setup failed, result = $%02X, callId = %08X", result, it->callId);
        denyCaller(actions, it->caller.address, denyReasonFor(result));

        // a calling SU its home or serving RFSS does not hold is asked to register again (BACA 6.5.2.1)
        if (result == CallResult::VCE_CALLING_SU_NOT_REG || result == CallResult::VCE_CALLING_SU_UNKNOWN) {
            const uint32_t callerId = it->caller.address;
            const bool callerWuid = it->caller.wuid;
            actions.push_back([this, callerId, callerWuid]() { m_p25->m_control->writeRF_TSDU_U_Reg_Cmd(callerId, callerWuid); });
        }

        erase(actions, it);
        return;
    }

    // honour the protection and initial transmitter the called home chose; the call is half duplex, as asked
    it->flags = halfDuplex(msg, "setup result");
    it->initialTx = (msg.initialTx == CallInitialTx::CALLED) ? CallInitialTx::CALLED : CallInitialTx::CALLING;
    it->serviceOptions = (uint8_t)((it->serviceOptions & ~LC_SVC_OPT_ENCRYPTION) |
        (((msg.flags & ROAM_CALL_FLAG_PROTECTED) != 0U) ? LC_SVC_OPT_ENCRYPTION : 0U));
    advanceRf(actions, it);
}

/* Handles CALL_CONFIRM for a called serving record. */

void UnitCallControl::handleConfirm(ActionList& actions, const CallMessage& msg)
{
    // the FNE confirms a segment it set up: a called serving one, or an in-call roaming one in the calling role
    auto it = findCall(CallRole::CALLED_SERVING, true, msg);
    if (it == m_calls.end()) {
        it = findCall(CallRole::CALLING_SERVING, true, msg);
    }

    if (it == m_calls.end() || it->state != State::AWAIT_CONFIRM) {
        return;
    }

    // the confirmation ends the retransmission of the success
    it->resend.stop();
    if ((msg.flags & ROAM_CALL_FLAG_RF_AVAILABLE) == 0U) {
        LogWarning(LOG_NET, "P25 ROAMING CALL, confirm without RF available, callId = %08X", it->callId);
        erase(actions, it);
        return;
    }

    // the grant follows the final confirm and names the first talker as source (BACA 6.5.2.4, 6.5.3.1(1);
    //  TIA-102.AABD-B 7.3.6); grantAired() establishes the call, or ends it when the grant fails
    queueGrant(actions, *it);
}

/* Handles CALL_RELEASE for either role. */

void UnitCallControl::handleRelease(ActionList& actions, const CallMessage& msg)
{
    // a release toward the calling side ends a calling serving record of this host's own setup or of an in-call
    //  roaming segment
    const CallRole::E role = (msg.direction == CallReleaseDir::TOWARD_CALLING) ? CallRole::CALLING_SERVING : CallRole::CALLED_SERVING;
    auto it = findCall(role, role == CallRole::CALLED_SERVING, msg);
    if (it == m_calls.end() && role == CallRole::CALLING_SERVING) {
        it = findCall(role, true, msg);
    }

    if (it == m_calls.end()) {
        return;
    }

    // only the calling unit's own request is denied; the SU of an in-call roaming segment made none here
    LogInfoEx(LOG_NET, "P25 ROAMING CALL, released by the network, reason = %u, callId = %08X", msg.reason, it->callId);
    if (role == CallRole::CALLING_SERVING && !it->inCallRoaming && it->state != State::CONNECTED) {
        denyCaller(actions, it->caller.address, denyReasonForRelease(msg.reason));
    }

    // releasing the voice channel ends an established call on air
    erase(actions, it);
}

/* Handles a general response rejecting a call control message this host sent. */

void UnitCallControl::handleRejected(ActionList& actions, uint32_t segmentId, uint8_t rejectedSubFunc)
{
    auto it = std::find_if(m_calls.begin(), m_calls.end(), [&](const Call& call) { return call.segmentId == segmentId; });
    if (it == m_calls.end()) {
        return;
    }

    LogWarning(LOG_NET, "P25 ROAMING CALL, FNE rejected subFunc = $%02X, callId = %08X", rejectedSubFunc, it->callId);
    if (it->role == CallRole::CALLING_SERVING && it->state != State::CONNECTED) {
        denyCaller(actions, it->caller.address, ReasonCode::DENY_SYS_UNSUPPORTED_SVC);
    }

    erase(actions, it);
}

/* Finds the pending U2U availability transaction between two units, by their home identities. */

std::vector<UnitCallControl::U2UAvailabilityTransaction>::iterator UnitCallControl::findU2UTransaction(const UnitParty& caller,
    const UnitParty& called)
{
    return std::find_if(m_u2uAvailabilityTransactions.begin(), m_u2uAvailabilityTransactions.end(),
        [&](const U2UAvailabilityTransaction& transaction) {
            return transaction.caller.suid == caller.suid && transaction.called.suid == called.suid;
        });
}

/* Requests a unit-to-unit voice channel for two own units. */

bool UnitCallControl::requestU2UGrant(const UnitParty& src, const UnitParty& dst, uint8_t serviceOptions,
    uint32_t confirmedUnitId)
{
    if (m_p25->isGrantAuthoritative()) {
        return m_p25->m_control->writeRF_TSDU_Grant(src.address, dst.address, serviceOptions, false, false, false, 0U, false,
            confirmedUnitId, &src, &dst);
    }

    return m_p25->m_network->writeGrantReq(modem::DVM_STATE::STATE_P25, src.address, dst.address, 0U, true, serviceOptions);
}

/* Gives the flags a call record keeps from a received setup or result. */

uint8_t UnitCallControl::halfDuplex(const CallMessage& msg, const char* what)
{
    if ((msg.flags & ROAM_CALL_FLAG_FULL_DUPLEX) != 0U) {
        LogWarning(LOG_NET, "P25 ROAMING CALL, %s states full duplex, this site carries unit-to-unit calls half duplex only, call carried half duplex, callId = %08X",
            what, msg.callId);
    }

    return (uint8_t)(msg.flags & ~ROAM_CALL_FLAG_FULL_DUPLEX);
}

/* Maps a call result to the deny reason aired to the calling unit. */

uint8_t UnitCallControl::denyReasonFor(uint8_t result)
{
    switch (result) {
    case CallResult::VCE_NO_RTP:
        return ReasonCode::DENY_NO_NET_RSRC_AVAIL;
    case CallResult::VCE_NO_RF:
    case CallResult::VCE_NO_RF_AT_CALLED_SERV:
        return ReasonCode::DENY_NO_RF_RSRC_AVAIL;
    case CallResult::VCE_CALLING_SU_INHIBITED:                  // closest available
    case CallResult::VCE_CALLING_SU_NOT_AUTHOR:
        return ReasonCode::DENY_REQ_UNIT_NOT_AUTH;
    case CallResult::VCE_CALLING_SU_NOT_REG:
        return ReasonCode::DENY_REQ_UNIT_NOT_REG_HOME;
    case CallResult::VCE_CALLING_SU_UNKNOWN:
        return ReasonCode::DENY_REQ_UNIT_NOT_VALID;
    case CallResult::VCE_CALLED_SU_NOT_REG:
        return ReasonCode::DENY_TGT_UNIT_NOT_REG_HOME;
    case CallResult::VCE_CALLED_SU_INHIBITED:                   // closest available
    case CallResult::VCE_CALLED_SU_NOT_AUTHOR:
        return ReasonCode::DENY_TGT_UNIT_NOT_AUTH;
    case CallResult::VCE_CALLED_SU_UNKNOWN:
        return ReasonCode::DENY_TGT_UNIT_NOT_VALID;
    case CallResult::VCE_CALLED_HOME_UNKNOWN:
        return ReasonCode::DENY_TGT_HOME_UNKNOWN;
    case CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV:             // closest available
    case CallResult::VCE_CALLED_SU_BUSY:                        // closest available
        return ReasonCode::DENY_TGT_UNIT_UNAVAILABLE;
    case CallResult::VCE_COLLIDING_CALL:
        return ReasonCode::DENY_SVC_IN_USE;
    case CallResult::VCE_CALLED_SU_REFUSE_CALL:
        return ReasonCode::DENY_TGT_UNIT_REFUSED;
    case CallResult::VCE_CANNOT_PROTECT_AUDIO:
    case CallResult::VCE_CANNOT_UNPROTECT_AUDIO:
        return ReasonCode::DENY_PROTECT_OPTION_NOT_VALID;
    case CallResult::VCE_VOCODER_MODES_UNACCEPTED:              // closest available
    case CallResult::GEN_PROC_UNSUPPORTED:
    default:
        return ReasonCode::DENY_SYS_UNSUPPORTED_SVC;
    }
}

/* Maps a release reason received during setup to the deny reason aired to the calling unit. */

uint8_t UnitCallControl::denyReasonForRelease(uint8_t reason)
{
    switch (reason) {
    case CallReleaseReason::NORMAL:
    case CallReleaseReason::CANCEL:
        return ReasonCode::DENY_SU_TERMINATED;
    case CallReleaseReason::HANG_TIME:
    case CallReleaseReason::NO_RESPONSE:
        return ReasonCode::DENY_CALL_TIMEOUT;
    case CallReleaseReason::ROAMED:
        return ReasonCode::DENY_TGT_UNIT_UNAVAILABLE;
    case CallReleaseReason::LINK_DOWN:
    case CallReleaseReason::POLICY:
    default:
        return ReasonCode::DENY_NO_NET_RSRC_AVAIL;
    }
}
