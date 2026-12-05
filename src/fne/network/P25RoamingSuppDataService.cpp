// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "fne/network/P25RoamingSuppDataService.h"
#include "common/network/RTPFNEHeader.h"
#include "common/p25/P25Defines.h"
#include "common/Log.h"

using namespace network;
using namespace network::roaming;

#include <cassert>
#include <cstring>
#include <iterator>
#include <set>

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

/** @brief Unit IDs at and above this value name General FNE addresses (BACD 2.1.1 item 3), which are not served here. */
const uint32_t SD_FIRST_FNE_UNIT_ID = p25::defines::WUID_FNE;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the P25RoamingSuppDataService class. */

P25RoamingSuppDataService::P25RoamingSuppDataService(P25RoamingService* roaming, P25RoamingServiceHost* host, P25RoamingSuppDataHost* sdHost) :
    m_roaming(roaming),
    m_host(host),
    m_sdHost(sdHost),
    m_mutex(),
    m_txns(),
    m_byPrev(),
    m_byNext(),
    m_byTag(),
    m_nextRecordId(0U),
    m_nextTxnId(0U),
    m_nextTagSeq(0U),
    m_lastNowMs(0U),
    m_interestServing(),
    m_interestHome(),
    m_interestTransit(),
    m_interestRelay(),
    m_interestDeregs(),
    m_interestAnswers(ROAM_FNE_ANSWER_CACHE_MAX),
    m_requestAnswers(ROAM_FNE_ANSWER_CACHE_MAX),
    m_received(),
    m_inhibitSystems(),
    m_operatorPeers()
{
    assert(roaming != nullptr);
    assert(host != nullptr);
    assert(sdHost != nullptr);
}

/* Processes one supplementary data message. */

void P25RoamingSuppDataService::process(const P25RoamingLink& ingress, uint8_t subFunc, const uint8_t* data, uint32_t length, uint64_t nowMs)
{
    // supplementary data runs only on roaming capable links, and only with a system identity
    if (!ingressCapable(ingress, subFunc)) {
        return;
    }

    uint32_t netId = 0U, sysId = 0U;
    if (!m_roaming->identity(netId, sysId)) {
        return;
    }

    const bool ingressFne = isFneLink(ingress);
    ActionList actions;


    // a version this build does not implement: a request is answered GEN_PROC_UNSUPPORTED, a response is dropped
    if (data != nullptr && length > 0U && !P25Roaming::knownVersion(data[0U])) {
        uint8_t buffer[MSG_ROAM_MAX_LEN];
        const uint32_t len = P25Roaming::encodeVersionReject(subFunc, data, length, buffer, MSG_ROAM_MAX_LEN);
        if (len > 0U) {
            LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u unsupported version = %u, subFunc = $%02X, answered GEN_PROC_UNSUPPORTED",
                linkName(ingress), ingress.peerId, (uint32_t)data[0U], subFunc);
            m_host->sendRoaming(ingress, NET_SUBFUNC::ROAM_GEN_RSP, buffer, len);
        }
        else {
            LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u unsupported version = %u, subFunc = $%02X, len = %u, dropped",
                linkName(ingress), ingress.peerId, (uint32_t)data[0U], subFunc, length);
        }
        return;
    }

    // a general response rejecting one of our supplementary data requests
    if (subFunc == NET_SUBFUNC::ROAM_GEN_RSP) {
        RoamingMessage gen;
        if (P25Roaming::decode(subFunc, data, length, gen) != RoamDecode::OK) {
            LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u malformed general response, dropped", linkName(ingress), ingress.peerId);
            return;
        }

        {
            std::lock_guard<std::mutex> lock(m_mutex);

            // the link may have gone down since it was checked; nothing is changed for a link already cleared
            if (!ingressCapable(ingress, subFunc)) {
                return;
            }

            handleRejected(actions, ingress, gen.txnId, gen.rejectedSubFunc, nowMs);
        }

        runActions(actions);
        return;
    }

    if (P25RoamingSuppData::isInterest(subFunc)) {
        SuppDataInterestMessage msg;
        const RoamDecode::E status = P25RoamingSuppData::decodeInterest(subFunc, data, length, msg);
        if (status != RoamDecode::OK) {
            LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u malformed subFunc = $%02X, len = %u, status = %u, dropped", linkName(ingress),
                ingress.peerId, subFunc, length, status);
            return;
        }

        // the group directory is read before the lock is taken
        bool groupHomed = false;
        if (subFunc == NET_SUBFUNC::ROAM_SD_INTEREST_REG && msg.sgid.netId == netId && msg.sgid.sysId == sysId) {
            GroupServiceProfile profile;
            groupHomed = m_host->findHomeGroup(msg.sgid.groupId, profile);
        }

        {
            std::lock_guard<std::mutex> lock(m_mutex);

            // the link may have gone down since it was checked; nothing is created for a link already cleared
            if (!ingressCapable(ingress, subFunc)) {
                return;
            }

            // a retransmission of a request already answered gets the same answer and changes nothing
            uint8_t rspSubFunc = 0U;
            std::vector<uint8_t> rsp;
            if (P25Roaming::isRequest(subFunc) && m_interestAnswers.find(ingress.key(), subFunc, data, length, nowMs, rspSubFunc, rsp)) {
                LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u retransmitted interest subFunc = $%02X, txnId = %08X, answered again",
                    linkName(ingress), ingress.peerId, subFunc, msg.txnId);
                queueRoamingSend(actions, m_host, ingress, rspSubFunc, rsp.data(), (uint32_t)rsp.size());
            }
            else {
                handleInterest(actions, ingress, ingressFne, msg, groupHomed, std::vector<uint8_t>(data, data + length), nowMs);
            }
        }

        runActions(actions);
        return;
    }

    // an unassigned sub-function in the supplementary data range: requests are answered as unsupported
    if (!P25RoamingSuppData::isTransaction(subFunc)) {
        if (P25Roaming::isRequest(subFunc) && data != nullptr && length >= ROAM_HEADER_LEN) {
            LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u unsupported request subFunc = $%02X, answered GEN_PROC_UNSUPPORTED",
                linkName(ingress), ingress.peerId, subFunc);

            RoamingMessage rsp;
            rsp.subFunc = NET_SUBFUNC::ROAM_GEN_RSP;
            rsp.txnId = GET_UINT32(data, 2U);
            rsp.rejectedSubFunc = subFunc;
            rsp.result = RoamResult::GEN_PROC_UNSUPPORTED;

            uint8_t buffer[MSG_ROAM_MAX_LEN];
            const uint32_t len = P25Roaming::encode(rsp, buffer, MSG_ROAM_MAX_LEN);
            if (len > 0U) {
                m_host->sendRoaming(ingress, NET_SUBFUNC::ROAM_GEN_RSP, buffer, len);
            }
        }
        else {
            LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u unknown response subFunc = $%02X, dropped", linkName(ingress), ingress.peerId,
                subFunc);
        }
        return;
    }

    SuppDataMessage msg;
    const RoamDecode::E status = P25RoamingSuppData::decode(subFunc, data, length, msg);
    if (status != RoamDecode::OK) {
        LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u malformed subFunc = $%02X, len = %u, status = %u, dropped", linkName(ingress),
            ingress.peerId, subFunc, length, status);
        return;
    }

    // registration, authorization and affiliation lookups reach into the FNE tables, so they are made before the lock
    View view;
    if (subFunc == NET_SUBFUNC::ROAM_SD_REQ) {
        view = viewRequest(msg, netId, sysId);

        // the calling serving RFSS states the group the source is affiliated to (BACD 3.9.5)
        const bool affZero = msg.affGroup.netId == 0U && msg.affGroup.sysId == 0U && msg.affGroup.groupId == 0U;
        if (!ingressFne && msg.targetRole == SuppDataRole::CALLING_SERVING && affZero && !ingress.upstream) {
            msg.affGroup = affiliatedGroup(ingress.peerId, msg.source, view.srcOwn, netId, sysId);
        }
    }

    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // the link may have gone down since it was checked; nothing is created for a link already cleared
        if (!ingressCapable(ingress, subFunc)) {
            return;
        }

        // a retransmission of a request whose transaction is discarded gets the answer the first copy got
        uint8_t rspSubFunc = 0U;
        std::vector<uint8_t> rsp;
        if (subFunc == NET_SUBFUNC::ROAM_SD_REQ && m_requestAnswers.find(ingress.key(), subFunc, data, length, nowMs, rspSubFunc, rsp)) {
            LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u retransmitted request, txnId = %08X, answered again", linkName(ingress), ingress.peerId,
                msg.txnId);
            queueRoamingSend(actions, m_host, ingress, rspSubFunc, rsp.data(), (uint32_t)rsp.size());
        }
        else {
            switch (subFunc) {
            case NET_SUBFUNC::ROAM_SD_REQ:
                m_received.assign(data, data + length);
                handleRequest(actions, ingress, ingressFne, msg, view, nowMs);
                m_received.clear();
                break;
            case NET_SUBFUNC::ROAM_SD_RSP:
                handleResponse(actions, ingress, msg, nowMs);
                break;
            case NET_SUBFUNC::ROAM_SD_SRSP:
                handleSecondary(actions, ingress, msg);
                break;
            default:
                break;
            }
        }
    }

    runActions(actions);
}

/* Sets the other systems whose requests to inhibit or uninhibit this system's units are accepted. */

void P25RoamingSuppDataService::setInhibitSystems(const std::vector<P25RoamingInhibitSystem>& systems)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_inhibitSystems.clear();
    for (const P25RoamingInhibitSystem& system : systems) {
        m_inhibitSystems.insert(SUID::systemKey(system.netId, system.sysId));
    }
}

/* Sets this system's site hosts allowed to originate an operator's radio inhibit or uninhibit. */

void P25RoamingSuppDataService::setOperatorPeers(const std::vector<uint32_t>& peers)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_operatorPeers.clear();
    m_operatorPeers.insert(peers.begin(), peers.end());
}

/* Fails every request leg using a link that went down. */

void P25RoamingSuppDataService::linkDown(const P25RoamingLink& link)
{
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const uint64_t nowMs = m_lastNowMs;

        // a transaction whose upstream hop is gone can no longer be answered; one whose leg is gone answers without it
        std::vector<uint64_t> erase;
        for (auto& entry : m_txns) {
            Txn& txn = entry.second;
            if (txn.prev == link) {
                erase.push_back(entry.first);
                continue;
            }

            bool changed = false;
            for (Leg& leg : txn.legs) {
                if (leg.link == link && leg.state == LEG_PENDING) {
                    leg.state = LEG_FAILED;
                    changed = true;
                }
            }

            if (changed && !txn.answered) {
                LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u link down, tag = $%05X.$%03X.%u/%08X failed toward it", linkName(link),
                    link.peerId, txn.req.tagRfss.netId, txn.req.tagRfss.sysId, txn.req.tagRfss.rfssId, txn.req.tagSeq);
                if ((txn.roles & (ROLE_DEST_HOME | ROLE_DEST_SERVING)) != 0U) {
                    evaluate(actions, txn, nowMs);
                }
                else {
                    answer(actions, txn, SuppDataResult::SDE_DOWNSTREAM_TIMEOUT, nullptr, nowMs);
                }
            }
        }

        for (uint64_t id : erase) {
            eraseTxn(id);
        }

        // interest registrations that used the link
        for (auto it = m_interestHome.begin(); it != m_interestHome.end();) {
            it = (it->second.link == link) ? m_interestHome.erase(it) : std::next(it);
        }

        for (auto it = m_interestTransit.begin(); it != m_interestTransit.end();) {
            it = (it->second.link == link) ? m_interestTransit.erase(it) : std::next(it);
        }

        for (auto it = m_interestRelay.begin(); it != m_interestRelay.end();) {
            const bool gone = it->second.ingress == link || it->first.first == link.key();
            it = gone ? m_interestRelay.erase(it) : std::next(it);
        }

        for (auto it = m_interestDeregs.begin(); it != m_interestDeregs.end();) {
            it = (it->second.link == link) ? m_interestDeregs.erase(it) : std::next(it);
        }

        m_interestAnswers.eraseLink(link.key());
        m_requestAnswers.eraseLink(link.key());

        // this FNE's own registrations try again at once, along whatever link now leads to the group home
        for (auto& entry : m_interestServing) {
            InterestServing& rec = entry.second;
            if (rec.link == link && (rec.state == SdInterestState::REGISTERING || rec.state == SdInterestState::REGISTERED)) {
                rec.state = SdInterestState::UNREACHABLE;
                rec.txnId = 0U;
                rec.retryAtMs = 0U;
            }
        }
    }

    runActions(actions);
}

/* Runs the transaction timers and the Group SD interest registrations. */

void P25RoamingSuppDataService::clock(uint64_t nowMs)
{
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_lastNowMs = nowMs;

        std::vector<uint64_t> erase;
        for (auto& entry : m_txns) {
            Txn& txn = entry.second;
            if (txn.answered) {
                if (nowMs >= txn.lingerUntilMs) {
                    erase.push_back(entry.first);
                }
                continue;
            }

            // a site host that does not answer in time counts as an unsuccessful delivery (BACD 5.4.4 local timeout)
            bool changed = false;
            for (Leg& leg : txn.legs) {
                if (leg.host && leg.state == LEG_PENDING && leg.deadlineMs != 0U && nowMs >= leg.deadlineMs) {
                    leg.state = LEG_ERROR;
                    leg.result = SuppDataResult::SDE_UNSUCCESSFUL_FWD;
                    changed = true;
                }
            }

            if (changed) {
                evaluate(actions, txn, nowMs);
                if (txn.answered) {
                    continue;
                }
            }

            // a request this FNE originated has no upstream hop to retransmit it: its legs still waiting are sent again,
            //  unchanged, on its own schedule until answered (the non-INVITE rule BACA invokes)
            if (txn.origin && nowMs < txn.deadlineMs && txn.resend.due(nowMs)) {
                for (const Leg& leg : txn.legs) {
                    if (leg.state == LEG_PENDING && !leg.bytes.empty()) {
                        queueRoamingSend(actions, m_host, leg.link, NET_SUBFUNC::ROAM_SD_REQ, leg.bytes.data(), (uint32_t)leg.bytes.size());
                    }
                }
            }

            if (nowMs < txn.deadlineMs) {
                continue;
            }

            switch (txn.timer) {
            case TIMER_CALLED_HOME:
                // SD_CalledHome_Timeout: answer the calling side and settle every serving RFSS still waiting (BACD 5.4.3(6))
                LogWarning(LOG_MASTER, "P25 ROAMING SD, tag = $%05X.$%03X.%u/%08X, %s, SD_CalledHome_Timeout", txn.req.tagRfss.netId,
                    txn.req.tagRfss.sysId, txn.req.tagRfss.rfssId, txn.req.tagSeq, P25RoamingSuppData::functionName(txn.req.function));
                answer(actions, txn, SuppDataResult::SDE_RESPONSE_TIMEOUT, nullptr, nowMs);
                sendSecondaries(actions, txn, SuppDataResult::SDE_RESPONSE_TIMEOUT, nullptr);
                break;
            case TIMER_END2END:
                LogWarning(LOG_MASTER, "P25 ROAMING SD, tag = $%05X.$%03X.%u/%08X, %s, SD_End2End_Timeout", txn.req.tagRfss.netId,
                    txn.req.tagRfss.sysId, txn.req.tagRfss.rfssId, txn.req.tagSeq, P25RoamingSuppData::functionName(txn.req.function));
                answer(actions, txn, SuppDataResult::SDE_DOWNSTREAM_TIMEOUT, nullptr, nowMs);
                break;
            default:
                answer(actions, txn, SuppDataResult::SDE_DOWNSTREAM_TIMEOUT, nullptr, nowMs);
                break;
            }
        }

        for (uint64_t id : erase) {
            eraseTxn(id);
        }

        // own units with a pending uninhibit that registered since the last pass (TIA-102.AABD-B 13.4.1)
        for (const SUID& unit : m_roaming->takeUninhibitRestarts()) {
            originateUninhibit(actions, unit, nowMs);
        }

        m_requestAnswers.expire(nowMs);
        interestClock(actions, nowMs);
    }

    runActions(actions);
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Gets the number of open or lingering transactions. */

size_t P25RoamingSuppDataService::transactionCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_txns.size();
}

/* Gets this FNE's Group SD interest registration state for a group. */

bool P25RoamingSuppDataService::interestState(const SGID& sgid, uint8_t& state) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_interestServing.find(sgid.pack());
    if (it == m_interestServing.end()) {
        return false;
    }

    state = it->second.state;
    return true;
}

/* Checks whether a serving RFSS holds a Group SD interest registration for a group homed here. */

bool P25RoamingSuppDataService::interestRegistered(const SGID& sgid, const RfssIdentity& serving) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_interestHome.find(std::make_pair(sgid.pack(), rfssKey(serving))) != m_interestHome.end();
}

/* Makes the host-side lookups for a request. */

P25RoamingSuppDataService::View P25RoamingSuppDataService::viewRequest(const SuppDataMessage& msg, uint32_t netId, uint32_t sysId) const
{
    View view;
    view.srcOwn = msg.source.netId == netId && msg.source.sysId == sysId;
    if (view.srcOwn) {
        view.srcAuthorized = m_host->isHomeUnitAuthorized(msg.source.unitId);
        view.srcKnown = m_host->isHomeUnitKnown(msg.source.unitId);
        view.srcInhibited = m_roaming->isHomeUnitInhibited(msg.source.unitId);
        view.srcPeer = m_host->findLocalUnitPeer(msg.source.unitId);
    }

    if (msg.groupDest) {
        view.dstOwn = msg.destGroup.netId == netId && msg.destGroup.sysId == sysId;
        if (view.dstOwn) {
            GroupServiceProfile profile;
            view.groupHomed = m_host->findHomeGroup(msg.destGroup.groupId, profile);
            if (view.groupHomed) {
                view.groupPeers = m_sdHost->localGroupPeers(msg.destGroup.groupId);
            }
        }
    }
    else {
        view.dstOwn = msg.destUnit.netId == netId && msg.destUnit.sysId == sysId;
        if (view.dstOwn && msg.destUnit.unitId < SD_FIRST_FNE_UNIT_ID) {
            view.dstAuthorized = m_host->isHomeUnitAuthorized(msg.destUnit.unitId);
            view.dstKnown = m_host->isHomeUnitKnown(msg.destUnit.unitId);
            view.dstInhibited = m_roaming->isHomeUnitInhibited(msg.destUnit.unitId);
            view.dstPeer = m_host->findLocalUnitPeer(msg.destUnit.unitId);
        }
    }

    return view;
}

/* Gets the group a source unit is affiliated to at the host that sent its request. */

SGID P25RoamingSuppDataService::affiliatedGroup(uint32_t peerId, const SUID& source, bool own, uint32_t netId, uint32_t sysId) const
{
    // a group homed in another system, as the host reported it
    P25RoamingService::HostGroupReport report;
    if (m_roaming->hostGroupReport(peerId, source, report)) {
        return report.sgid;
    }

    // a talkgroup of this system
    SGID sgid;
    const uint32_t groupId = m_sdHost->localGroupAffiliation(peerId, source, own);
    if (groupId != 0U && groupId <= ROAM_MAX_GROUP_ID) {
        sgid.netId = netId;
        sgid.sysId = sysId;
        sgid.groupId = groupId;
    }

    return sgid;
}

/* Checks that a link negotiated P25 roaming and logs a message dropped on one that did not. */

bool P25RoamingSuppDataService::ingressCapable(const P25RoamingLink& ingress, uint8_t subFunc) const
{
    if (!m_roaming->isLinkCapable(ingress)) {
        LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u subFunc = $%02X on a link that is not roaming capable, dropped", linkName(ingress),
            ingress.peerId, subFunc);
        return false;
    }

    return true;
}

/* Gets whether the far end of a link is a foreign FNE. */

bool P25RoamingSuppDataService::isFneLink(const P25RoamingLink& link) const
{
    // a roaming capable FNE link always names another system (P25RoamingService::linkUp refuses this system's identity)
    uint32_t netId = 0U, sysId = 0U;
    return m_roaming->foreignSystem(link, netId, sysId);
}

/* Handles an SD_REQ. */

void P25RoamingSuppDataService::handleRequest(ActionList& actions, const P25RoamingLink& ingress, bool ingressFne, const SuppDataMessage& msg,
    const View& view, uint64_t nowMs)
{
    const SUID& src = msg.source;

    // a repeated request on a hop already open is answered again once answered, and otherwise ignored
    auto dup = m_byPrev.find(HopKey(ingress.key(), msg.txnId));
    if (dup != m_byPrev.end()) {
        Txn& txn = m_txns[dup->second];
        if (txn.answered && txn.answer.subFunc != 0U) {
            LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u repeated request, txnId = %08X, answered again, result = $%02X", linkName(ingress),
                ingress.peerId, msg.txnId, txn.answer.result);
            queueSend(actions, ingress, txn.answer);
        }
        else if (txn.received == m_received) {
            // a retransmission while the transaction is open goes on, unchanged, on every leg still waiting
            LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u retransmitted request, txnId = %08X, in progress, sent again", linkName(ingress),
                ingress.peerId, msg.txnId);
            for (const Leg& leg : txn.legs) {
                if (leg.state == LEG_PENDING && !leg.bytes.empty()) {
                    queueRoamingSend(actions, m_host, leg.link, NET_SUBFUNC::ROAM_SD_REQ, leg.bytes.data(), (uint32_t)leg.bytes.size());
                }
            }
        }
        else {
            LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u repeated request, txnId = %08X, in progress, ignored", linkName(ingress),
                ingress.peerId, msg.txnId);
        }
        return;
    }

    // a host asks only for its calling serving role, and only an FNE asks for the others
    const bool hostRole = msg.targetRole == SuppDataRole::CALLING_SERVING;
    if (ingressFne == hostRole) {
        LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u role %u not taken from this link, txnId = %08X, dropped", linkName(ingress),
            ingress.peerId, msg.targetRole, msg.txnId);
        return;
    }

    // a host tags its request with an RFSS of this system, and a unit never sends to itself
    uint32_t netId = 0U, sysId = 0U;
    m_roaming->identity(netId, sysId);
    if ((!ingressFne && (msg.tagRfss.netId != netId || msg.tagRfss.sysId != sysId)) || (!msg.groupDest && msg.destUnit == src)) {
        LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u request with a foreign tag or to the source itself, txnId = %08X, dropped",
            linkName(ingress), ingress.peerId, msg.txnId);
        return;
    }

    // the tag keys the request at every FNE it reaches, so a host tags it with the RFSS it logged in as; dropped as a
    //  foreign tag is otherwise
    if (!ingressFne && !m_roaming->admitRfssClaim(actions, ingress, msg.subFunc, msg.tagRfss)) {
        return;
    }

    // An FNE asks for a role on behalf of one system: the calling serving RFSS (the tag) asks for the calling home
    //  role, the source's home for the called home role, and the destination's home (the unit's or the group's) for the
    //  called serving role; a transit FNE relays each unchanged. That system must be the one the link presented at login
    //  or one configured behind it; otherwise the request is refused as the receiver of the role refuses a request it
    //  does not accept, before any record changes or anything is sent on. An unknown role is dropped below.
    if (ingressFne) {
        bool known = true;
        uint32_t speakerNetId = 0U, speakerSysId = 0U;
        uint8_t refusal = 0U;
        switch (msg.targetRole) {
        case SuppDataRole::CALLING_HOME:
            speakerNetId = msg.tagRfss.netId;
            speakerSysId = msg.tagRfss.sysId;
            refusal = SuppDataResult::SDE_CALLING_NR;
            break;
        case SuppDataRole::CALLED_HOME:
            speakerNetId = src.netId;
            speakerSysId = src.sysId;
            refusal = SuppDataResult::SDE_CALLED_NOT_AUTH;
            break;
        case SuppDataRole::CALLED_SERVING:
            speakerNetId = msg.groupDest ? msg.destGroup.netId : msg.destUnit.netId;
            speakerSysId = msg.groupDest ? msg.destGroup.sysId : msg.destUnit.sysId;
            refusal = msg.groupDest ? SuppDataResult::SDE_GROUP_UNKNOWN : SuppDataResult::SDE_SU_NR_AT_SERVING;
            break;
        default:
            known = false;
            break;
        }

        if (known && !m_roaming->admitLinkClaim(actions, ingress, msg.subFunc, speakerNetId, speakerSysId)) {
            queueReject(actions, ingress, msg, refusal);
            return;
        }
    }

    // the same request arriving on a second path for the same role is a loop or a duplicate, not a new request
    const TagKey tag(rfssKey(msg.tagRfss), msg.tagSeq, msg.targetRole, rfssKey(msg.serving));
    if (m_byTag.find(tag) != m_byTag.end()) {
        LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u request tag = $%05X.$%03X.%u/%08X already open for role %u, dropped",
            linkName(ingress), ingress.peerId, msg.tagRfss.netId, msg.tagRfss.sysId, msg.tagRfss.rfssId, msg.tagSeq, msg.targetRole);
        return;
    }

    LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u request, %s, role %u, tag = $%05X.$%03X.%u/%08X, src = $%05X.$%03X.$%06X, %s = $%05X.$%03X.$%06X",
        linkName(ingress), ingress.peerId, P25RoamingSuppData::functionName(msg.function), msg.targetRole, msg.tagRfss.netId, msg.tagRfss.sysId,
        msg.tagRfss.rfssId, msg.tagSeq, src.netId, src.sysId, src.unitId, msg.groupDest ? "group" : "dst",
        msg.groupDest ? msg.destGroup.netId : msg.destUnit.netId, msg.groupDest ? msg.destGroup.sysId : msg.destUnit.sysId,
        msg.groupDest ? msg.destGroup.groupId : msg.destUnit.unitId);

    // the hop count bounds a request that a misconfigured system table would loop
    const uint8_t hops = ingressFne ? (uint8_t)((msg.hopCount > 0U) ? (msg.hopCount - 1U) : 0U) : ROAM_DEFAULT_HOP_COUNT;
    const uint32_t dstNetId = msg.groupDest ? msg.destGroup.netId : msg.destUnit.netId;
    const uint32_t dstSysId = msg.groupDest ? msg.destGroup.sysId : msg.destUnit.sysId;
    const RfssIdentity noServing;

    // legs to send: link, host flag, target role, named serving RFSS
    std::vector<std::tuple<P25RoamingLink, bool, uint8_t, RfssIdentity>> plan;
    uint8_t roles = 0U;
    uint8_t role = msg.targetRole;
    bool planned = false;
    while (!planned) {
        switch (role) {
        case SuppDataRole::CALLING_SERVING:
        {
            // An operator's request names this system's General FNE address as its source (an administrator, BACD
            //  2.1.1.11, 2.1.1.12), which no site holds a registration for. Local policy: it is taken only from a listed
            //  host of this system and only for radio inhibit and uninhibit, and is then known, registered and
            //  authorized at this system, its calling home (BACD 5.4.2(2)); anything else with that source is refused
            //  as an unauthorized calling party before anything is recorded or sent on.
            if (isOperatorSource(src, netId, sysId)) {
                if (!operatorRequestAccepted(ingress, ingressFne, msg)) {
                    queueInhibitRefusal(actions, ingress, msg, SuppDataResult::SDE_CALLING_NOT_AUTH);
                    queueReject(actions, ingress, msg, SuppDataResult::SDE_CALLING_NOT_AUTH);
                    return;
                }

                roles |= ROLE_CALLING_SERVING;
                role = SuppDataRole::CALLING_HOME;
                continue;
            }

            // the calling serving RFSS must hold the source's registration, which the calling home would otherwise refuse
            //  (BACD 5.4.2(2)(b)); a roamer admitted without a home registration has no served-roamer record and so no
            //  supplementary data service
            bool registered = false;
            if (view.srcOwn) {
                P25RoamingService::HomeRecord home;
                registered = !ingress.upstream && view.srcPeer == ingress.peerId && !m_roaming->homeRecord(src, home);
            }
            else {
                P25RoamingService::ServingRecord rec;
                registered = m_roaming->servingRecord(src, rec) && rec.link == ingress && rec.serving == msg.tagRfss;
            }

            if (!registered) {
                queueReject(actions, ingress, msg, SuppDataResult::SDE_CALLING_NR);
                return;
            }

            roles |= ROLE_CALLING_SERVING;
            if (view.srcOwn) {
                role = SuppDataRole::CALLING_HOME;
                continue;
            }

            P25RoamingLink egress;
            if (!m_roaming->systemLink(src.netId, src.sysId, egress)) {
                queueReject(actions, ingress, msg, SuppDataResult::SDE_DOWNSTREAM_TIMEOUT);
                return;
            }

            plan.push_back(std::make_tuple(egress, false, (uint8_t)SuppDataRole::CALLING_HOME, noServing));
            planned = true;
            break;
        }

        case SuppDataRole::CALLING_HOME:
        {
            // not ours: transit toward the source's home
            if (!view.srcOwn) {
                P25RoamingLink egress;
                if (hops == 0U || !m_roaming->systemLink(src.netId, src.sysId, egress) || egress == ingress) {
                    queueReject(actions, ingress, msg, SuppDataResult::SDE_DOWNSTREAM_TIMEOUT);
                    return;
                }

                plan.push_back(std::make_tuple(egress, false, (uint8_t)SuppDataRole::CALLING_HOME, noServing));
                planned = true;
                break;
            }

            // this system's General FNE address as the source is an operator's request, taken only through this FNE's
            //  own calling serving role above; another system never speaks for it
            const bool operatorSource = isOperatorSource(src, netId, sysId);
            if (operatorSource && (roles & ROLE_CALLING_SERVING) == 0U) {
                queueInhibitRefusal(actions, ingress, msg, SuppDataResult::SDE_CALLING_NOT_AUTH);
                queueReject(actions, ingress, msg, SuppDataResult::SDE_CALLING_NOT_AUTH);
                return;
            }

            // calling home checks, in BACD 5.4.2(2) order; a unit the RID ACL does not list is unknown, one it disables
            //  is not authorized, and radio inhibited is a unit recorded after an inhibit command; an operator's request
            //  admitted above passes them
            if (!operatorSource && !view.srcKnown) {
                queueReject(actions, ingress, msg, SuppDataResult::SDE_CALLING_UNKNOWN);
                return;
            }

            P25RoamingService::HomeRecord home;
            const bool registered = ((roles & ROLE_CALLING_SERVING) != 0U) ||
                (m_roaming->homeRecord(src, home) && home.link == ingress && home.serving == msg.tagRfss);
            if (!registered) {
                queueReject(actions, ingress, msg, SuppDataResult::SDE_CALLING_NR);
                return;
            }

            if (!operatorSource && !view.srcAuthorized) {
                queueReject(actions, ingress, msg, SuppDataResult::SDE_CALLING_NOT_AUTH);
                return;
            }

            if (!operatorSource && view.srcInhibited) {
                queueReject(actions, ingress, msg, SuppDataResult::SDE_CALLING_INHIBITED);
                return;
            }

            roles |= ROLE_CALLING_HOME;
            if (view.dstOwn) {
                role = SuppDataRole::CALLED_HOME;
                continue;
            }

            P25RoamingLink egress;
            if (hops == 0U || !m_roaming->systemLink(dstNetId, dstSysId, egress)) {
                queueReject(actions, ingress, msg, SuppDataResult::SDE_HOME_RFSS_UNKNOWN);
                return;
            }

            plan.push_back(std::make_tuple(egress, false, (uint8_t)SuppDataRole::CALLED_HOME, noServing));
            planned = true;
            break;
        }

        case SuppDataRole::CALLED_HOME:
        {
            // not ours: transit toward the destination's home
            if (!view.dstOwn) {
                P25RoamingLink egress;
                if (hops == 0U || !m_roaming->systemLink(dstNetId, dstSysId, egress) || egress == ingress) {
                    queueReject(actions, ingress, msg, SuppDataResult::SDE_HOME_RFSS_UNKNOWN);
                    return;
                }

                plan.push_back(std::make_tuple(egress, false, (uint8_t)SuppDataRole::CALLED_HOME, noServing));
                planned = true;
                break;
            }

            if (msg.groupDest) {
                // group home: the forwarding list is every serving RFSS with a Group SD interest registration, plus this
                //  system's own sites affiliated to the group (BACD 5.4.3(2), (3))
                if (!view.groupHomed) {
                    queueReject(actions, ingress, msg, SuppDataResult::SDE_GROUP_UNKNOWN);
                    return;
                }

                roles |= ROLE_DEST_HOME;
                const uint64_t key = msg.destGroup.pack();
                if (hops > 0U) {
                    for (auto it = m_interestHome.lower_bound(std::make_pair(key, (uint64_t)0U)); it != m_interestHome.end() &&
                        it->first.first == key; ++it) {
                        plan.push_back(std::make_tuple(it->second.link, false, (uint8_t)SuppDataRole::CALLED_SERVING, it->second.serving));
                    }
                }

                for (uint32_t peerId : view.groupPeers) {
                    P25RoamingLink link;
                    link.peerId = peerId;
                    if (!m_roaming->isLinkCapable(link) || isFneLink(link)) {
                        LogWarning(LOG_MASTER, "P25 ROAMING SD, PEER %u holds group $%04X but is not roaming capable, not delivered", peerId,
                            msg.destGroup.groupId);
                        continue;
                    }

                    roles |= ROLE_DEST_SERVING;
                    plan.push_back(std::make_tuple(link, true, (uint8_t)SuppDataRole::CALLED_SERVING, noServing));
                }

                queueEmergency(actions, msg, view.groupPeers);
                if (plan.empty()) {
                    queueReject(actions, ingress, msg, SuppDataResult::SDE_NULL_TARGET);
                    return;
                }

                planned = true;
                break;
            }

            // called home checks, in BACD 5.4.3(2) order; General FNE addresses are not served (BACD 2.1.1 item 3), a unit
            //  the RID ACL does not list is unknown, one it disables is not authorized, and radio inhibited is a unit
            //  recorded after an inhibit command
            if (msg.destUnit.unitId >= SD_FIRST_FNE_UNIT_ID || !view.dstKnown) {
                queueReject(actions, ingress, msg, SuppDataResult::SDE_CALLED_UNKNOWN);
                return;
            }

            // local policy: radio inhibit, uninhibit, detach, individual regroup (and its cancel) and unit monitor of a
            //  unit of this system requested from another system are refused unless that system is configured, before
            //  anything is sent toward the unit's serving system
            if (isGatedFunction(msg.function) && !inhibitRequestAccepted(ingress, ingressFne, msg, view, roles)) {
                queueInhibitRefusal(actions, ingress, msg, SuppDataResult::SDE_CALLED_NOT_AUTH);
                queueReject(actions, ingress, msg, SuppDataResult::SDE_CALLED_NOT_AUTH);
                return;
            }

            P25RoamingService::HomeRecord home;
            if (m_roaming->homeRecord(msg.destUnit, home)) {
                roles |= ROLE_DEST_HOME;
                if (isFneLink(home.link)) {
                    if (hops == 0U) {
                        queueReject(actions, ingress, msg, SuppDataResult::SDE_CALLED_NR);
                        return;
                    }

                    plan.push_back(std::make_tuple(home.link, false, (uint8_t)SuppDataRole::CALLED_SERVING, noServing));
                }
                else {
                    roles |= ROLE_DEST_SERVING;
                    plan.push_back(std::make_tuple(home.link, true, (uint8_t)SuppDataRole::CALLED_SERVING, noServing));
                }
            }
            else if (view.dstPeer != 0U) {
                P25RoamingLink link;
                link.peerId = view.dstPeer;
                if (!m_roaming->isLinkCapable(link)) {
                    queueReject(actions, ingress, msg, SuppDataResult::SDE_CALLED_NR);
                    return;
                }

                roles |= ROLE_DEST_HOME | ROLE_DEST_SERVING;
                plan.push_back(std::make_tuple(link, true, (uint8_t)SuppDataRole::CALLED_SERVING, noServing));
            }
            else {
                queueReject(actions, ingress, msg, SuppDataResult::SDE_CALLED_NR);
                return;
            }

            if (!view.dstAuthorized) {
                queueReject(actions, ingress, msg, SuppDataResult::SDE_CALLED_NOT_AUTH);
                return;
            }

            // a radio inhibited unit is refused everything except what is meant to reach an inhibited radio: uninhibit,
            //  radio check and radio detach (BACD 5.4.3(2)(e))
            if (view.dstInhibited && !reachesInhibited(msg.function)) {
                queueReject(actions, ingress, msg, SuppDataResult::SDE_CALLED_INHIBITED);
                return;
            }

            // The inhibited condition holds from the command on, acknowledged or not (TIA-102.AABD-B 13.3). An uninhibit
            //  makes the unit a normal unit with the uninhibit pending until the unit acknowledges it (13.4, 13.4.1);
            //  recorded as it goes out, so that an inhibit sent while it is in flight is not undone by its failure.
            if (msg.function == SuppDataFunction::RADIO_INHIBIT) {
                m_roaming->recordRadioInhibit(msg.destUnit.unitId);
            }
            else if (msg.function == SuppDataFunction::RADIO_UNINHIBIT) {
                m_roaming->recordRadioUninhibitPending(msg.destUnit.unitId);
            }

            planned = true;
            break;
        }

        case SuppDataRole::CALLED_SERVING:
        {
            if (msg.groupDest) {
                // a group serving RFSS delivers only with its interest registered (BACD 5.4.4(2)), and only what arrives
                //  on the link the group home's successful answer came back on; another FNE relays toward the serving
                //  RFSS whose registration it carried
                if (msg.serving == ownServing()) {
                    auto it = m_interestServing.find(msg.destGroup.pack());
                    if (it == m_interestServing.end() || it->second.state != SdInterestState::REGISTERED || it->second.homeLink != ingress) {
                        queueReject(actions, ingress, msg, SuppDataResult::SDE_GROUP_UNKNOWN);
                        return;
                    }

                    std::set<uint32_t> peers;
                    P25RoamingService::GroupServingRecord rec;
                    if (m_roaming->groupRegistration(msg.destGroup, rec)) {
                        for (uint64_t member : rec.members) {
                            peers.insert((uint32_t)(member >> 32));
                        }
                    }

                    std::vector<uint32_t> hosts;
                    for (uint32_t peerId : peers) {
                        P25RoamingLink link;
                        link.peerId = peerId;
                        if (m_roaming->isLinkCapable(link) && !isFneLink(link)) {
                            plan.push_back(std::make_tuple(link, true, (uint8_t)SuppDataRole::CALLED_SERVING, noServing));
                            hosts.push_back(peerId);
                        }
                    }

                    queueEmergency(actions, msg, hosts);
                    if (plan.empty()) {
                        queueReject(actions, ingress, msg, SuppDataResult::SDE_UNSUCCESSFUL_FWD);
                        return;
                    }

                    roles |= ROLE_DEST_SERVING;
                    planned = true;
                    break;
                }

                auto it = m_interestTransit.find(std::make_pair(msg.destGroup.pack(), rfssKey(msg.serving)));
                if (it == m_interestTransit.end() || hops == 0U || it->second.link == ingress) {
                    queueReject(actions, ingress, msg, SuppDataResult::SDE_GROUP_UNKNOWN);
                    return;
                }

                plan.push_back(std::make_tuple(it->second.link, false, (uint8_t)SuppDataRole::CALLED_SERVING, msg.serving));
                planned = true;
                break;
            }

            // the destination SU must be registered behind this FNE (BACD 5.4.4(2))
            P25RoamingService::ServingRecord rec;
            if (view.dstOwn || !m_roaming->servingRecord(msg.destUnit, rec)) {
                queueReject(actions, ingress, msg, SuppDataResult::SDE_SU_NR_AT_SERVING);
                return;
            }

            // the gated functions for a roamer are taken only from its home, on the link its Serving Registration
            //  went out on; from any other link the roamer is not registered as far as that link is told
            if (isGatedFunction(msg.function) && rec.homeLink != ingress) {
                queueInhibitRefusal(actions, ingress, msg, SuppDataResult::SDE_SU_NR_AT_SERVING);
                queueReject(actions, ingress, msg, SuppDataResult::SDE_SU_NR_AT_SERVING);
                return;
            }

            // the served-roamer record of a transit FNE points on toward the serving FNE
            if (isFneLink(rec.link)) {
                if (hops == 0U || rec.link == ingress) {
                    queueReject(actions, ingress, msg, SuppDataResult::SDE_SU_NR_AT_SERVING);
                    return;
                }

                plan.push_back(std::make_tuple(rec.link, false, (uint8_t)SuppDataRole::CALLED_SERVING, noServing));
                planned = true;
                break;
            }

            roles |= ROLE_DEST_SERVING;
            plan.push_back(std::make_tuple(rec.link, true, (uint8_t)SuppDataRole::CALLED_SERVING, noServing));
            planned = true;
            break;
        }

        default:
            LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u unknown role %u, txnId = %08X, dropped", linkName(ingress), ingress.peerId, role,
                msg.txnId);
            return;
        }
    }

    Txn txn;
    txn.req = msg;
    txn.prev = ingress;
    txn.prevTxnId = msg.txnId;
    txn.roles = roles;
    txn.received = m_received;
    if ((roles & ROLE_DEST_HOME) != 0U) {
        txn.timer = TIMER_CALLED_HOME;
        txn.deadlineMs = nowMs + ROAM_SD_CALLED_HOME_TIMEOUT_MS;
    }
    else if ((roles & ROLE_CALLING_SERVING) != 0U) {
        txn.timer = TIMER_END2END;
        txn.deadlineMs = nowMs + ROAM_SD_END2END_TIMEOUT_MS;
    }
    else {
        txn.timer = TIMER_GUARD;
        txn.deadlineMs = nowMs + ROAM_SD_GUARD_MS;
    }

    const uint64_t id = storeTxn(txn, tag);
    for (const auto& leg : plan) {
        addLeg(actions, id, std::get<0>(leg), std::get<1>(leg), std::get<2>(leg), std::get<1>(leg) ? ROAM_DEFAULT_HOP_COUNT : hops,
            std::get<3>(leg), nowMs);
    }
}

/* Handles an SD_RSP from a leg. */

void P25RoamingSuppDataService::handleResponse(ActionList& actions, const P25RoamingLink& ingress, const SuppDataMessage& msg, uint64_t nowMs)
{
    auto it = m_byNext.find(HopKey(ingress.key(), msg.txnId));
    if (it == m_byNext.end()) {
        LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u response matches no request, txnId = %08X, result = $%02X, dropped", linkName(ingress),
            ingress.peerId, msg.txnId, msg.result);
        return;
    }

    Txn& txn = m_txns[it->second];
    Leg* leg = nullptr;
    for (Leg& l : txn.legs) {
        if (l.link == ingress && l.txnId == msg.txnId) {
            leg = &l;
        }
    }

    if (leg == nullptr || leg->state != LEG_PENDING) {
        return;
    }

    // a response names the request it answers
    if (msg.function != txn.req.function || !(msg.source == txn.req.source) || msg.tagSeq != txn.req.tagSeq) {
        LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u response does not match its request, txnId = %08X, dropped", linkName(ingress),
            ingress.peerId, msg.txnId);
        return;
    }

    // a site host answers success, SDE_SU_NR_AT_SERVING, or an unsuccessful delivery
    uint8_t result = msg.result;
    if (leg->host && result != SuppDataResult::SUCCESS && result != SuppDataResult::SDE_SU_NR_AT_SERVING) {
        result = SuppDataResult::SDE_UNSUCCESSFUL_FWD;
    }

    leg->result = result;
    if (result == SuppDataResult::SUCCESS) {
        leg->state = LEG_SUCCESS;
    }
    else {
        leg->state = P25RoamingSuppData::isResponseResult(result) ? LEG_ERROR : LEG_REJECTED;
    }

    LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u response, %s, tag = $%05X.$%03X.%u/%08X, result = $%02X", linkName(ingress), ingress.peerId,
        P25RoamingSuppData::functionName(txn.req.function), txn.req.tagRfss.netId, txn.req.tagRfss.sysId, txn.req.tagRfss.rfssId,
        txn.req.tagSeq, result);

    // a later success after the first is not answered (BACD 5.4.3(4c) SDE_PREVIOUS_RESPONDER needs a hop-level reply
    //  this transport does not carry)
    if (txn.answered) {
        return;
    }

    const bool fanout = (txn.roles & (ROLE_DEST_HOME | ROLE_DEST_SERVING)) != 0U;
    if (result == SuppDataResult::SUCCESS) {
        // the destination home's unit acknowledged its uninhibit and is a normal unit again (TIA-102.AABD-B 13.4.1)
        if ((txn.roles & ROLE_DEST_HOME) != 0U && !txn.req.groupDest && txn.req.function == SuppDataFunction::RADIO_UNINHIBIT) {
            m_roaming->recordRadioUninhibit(txn.req.destUnit.unitId);
        }


        // the first success is returned, and every other leg still waiting is settled (BACD 5.4.3(4b))
        answer(actions, txn, SuppDataResult::SUCCESS, &msg, nowMs);
        if (fanout) {
            sendSecondaries(actions, txn, SuppDataResult::SUCCESS, &msg);
        }
        return;
    }

    if (!fanout) {
        answer(actions, txn, result, nullptr, nowMs);
        return;
    }

    evaluate(actions, txn, nowMs);
}

/* Handles an SD_SRSP from the upstream hop of a transaction. */

void P25RoamingSuppDataService::handleSecondary(ActionList& actions, const P25RoamingLink& ingress, const SuppDataMessage& msg)
{
    auto it = m_byPrev.find(HopKey(ingress.key(), msg.txnId));
    if (it == m_byPrev.end()) {
        LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u secondary response matches no request, txnId = %08X, dropped", linkName(ingress),
            ingress.peerId, msg.txnId);
        return;
    }

    Txn& txn = m_txns[it->second];
    if (txn.secondaryRelayed) {
        return;
    }

    LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u secondary response, tag = $%05X.$%03X.%u/%08X, result = $%02X", linkName(ingress),
        ingress.peerId, txn.req.tagRfss.netId, txn.req.tagRfss.sysId, txn.req.tagRfss.rfssId, txn.req.tagSeq, msg.result);

    // the secondary response ends the procedure at a destination serving RFSS (BACD 5.4.4) and passes on to its hosts
    txn.secondaryRelayed = true;
    sendSecondaries(actions, txn, msg.result, (msg.result == SuppDataResult::SUCCESS) ? &msg : nullptr);
    if (!txn.answered) {
        txn.answered = true;
        txn.lingerUntilMs = m_lastNowMs + ROAM_SD_LINGER_MS;
    }
}

/* Handles a ROAM_GEN_RSP rejecting a supplementary data request this FNE sent. */

void P25RoamingSuppDataService::handleRejected(ActionList& actions, const P25RoamingLink& ingress, uint32_t txnId, uint8_t rejectedSubFunc,
    uint64_t nowMs)
{
    LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u rejected subFunc = $%02X, txnId = %08X", linkName(ingress), ingress.peerId, rejectedSubFunc,
        txnId);

    if (rejectedSubFunc == NET_SUBFUNC::ROAM_SD_REQ) {
        auto it = m_byNext.find(HopKey(ingress.key(), txnId));
        if (it == m_byNext.end()) {
            return;
        }

        Txn& txn = m_txns[it->second];
        for (Leg& leg : txn.legs) {
            if (leg.link == ingress && leg.txnId == txnId && leg.state == LEG_PENDING) {
                leg.state = LEG_FAILED;
            }
        }

        if (!txn.answered) {
            if ((txn.roles & (ROLE_DEST_HOME | ROLE_DEST_SERVING)) != 0U) {
                evaluate(actions, txn, nowMs);
            }
            else {
                answer(actions, txn, SuppDataResult::SDE_DOWNSTREAM_TIMEOUT, nullptr, nowMs);
            }
        }
        return;
    }

    if (rejectedSubFunc != NET_SUBFUNC::ROAM_SD_INTEREST_REG && rejectedSubFunc != NET_SUBFUNC::ROAM_SD_INTEREST_DEREG) {
        return;
    }

    // a relayed registration answers its sender as unsupported
    auto relay = m_interestRelay.find(HopKey(ingress.key(), txnId));
    if (relay != m_interestRelay.end()) {
        SuppDataInterestMessage rsp;
        rsp.subFunc = (relay->second.subFunc == NET_SUBFUNC::ROAM_SD_INTEREST_REG) ? NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP :
            NET_SUBFUNC::ROAM_SD_INTEREST_DEREG_RSP;
        rsp.txnId = relay->second.ingressTxnId;
        rsp.sgid = relay->second.sgid;
        rsp.serving = relay->second.serving;
        rsp.result = SuppDataInterestResult::GEN_PROC_UNSUPPORTED;
        queueInterest(actions, relay->second.ingress, rsp);
        m_interestRelay.erase(relay);
        return;
    }

    for (auto& entry : m_interestServing) {
        InterestServing& rec = entry.second;
        if (rec.txnId == txnId && rec.link == ingress) {
            rec.state = SdInterestState::STOPPED;
            rec.txnId = 0U;
        }
    }
}

/* Handles a Group SD interest registration message. */

void P25RoamingSuppDataService::handleInterest(ActionList& actions, const P25RoamingLink& ingress, bool ingressFne,
    const SuppDataInterestMessage& msg, bool groupHomed, const std::vector<uint8_t>& request, uint64_t nowMs)
{
    uint32_t netId = 0U, sysId = 0U;
    m_roaming->identity(netId, sysId);
    const bool ownGroup = msg.sgid.netId == netId && msg.sgid.sysId == sysId;
    const std::pair<uint64_t, uint64_t> key(msg.sgid.pack(), rfssKey(msg.serving));

    switch (msg.subFunc) {
    case NET_SUBFUNC::ROAM_SD_INTEREST_REG:
    case NET_SUBFUNC::ROAM_SD_INTEREST_DEREG:
    {
        const bool reg = msg.subFunc == NET_SUBFUNC::ROAM_SD_INTEREST_REG;
        SuppDataInterestMessage rsp;
        rsp.subFunc = reg ? NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP : NET_SUBFUNC::ROAM_SD_INTEREST_DEREG_RSP;
        rsp.txnId = msg.txnId;
        rsp.sgid = msg.sgid;
        rsp.serving = msg.serving;

        // only another system's FNE registers interest (a site host has no serving RFSS of its own here)
        if (!ingressFne) {
            rsp.result = SuppDataInterestResult::GEN_PROC_UNSUPPORTED;
            queueInterest(actions, ingress, rsp);
            return;
        }

        // the serving RFSS named is the system the request speaks for: the one the link presented at login or one
        //  configured behind it, checked at the group home and at every transit FNE before any record changes; a
        //  registration is refused as one the group home disallows, a deregistration as one never registered
        if (!m_roaming->admitLinkClaim(actions, ingress, msg.subFunc, msg.serving.netId, msg.serving.sysId)) {
            rsp.result = reg ? SuppDataInterestResult::MME_OBJECT_REG_DISALLOWED : SuppDataInterestResult::MME_OBJ_NOT_REG_AT_SERV;
            queueInterest(actions, ingress, rsp);
            return;
        }

        if (!ownGroup) {
            // transit toward the group home; a request with no way on is dropped and the serving RFSS retries later
            const uint8_t hops = (msg.hopCount > 0U) ? (uint8_t)(msg.hopCount - 1U) : 0U;
            P25RoamingLink egress;
            if (hops == 0U || !m_roaming->systemLink(msg.sgid.netId, msg.sgid.sysId, egress) || egress == ingress) {
                LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u interest subFunc = $%02X for group $%05X.$%03X.$%04X has no route, dropped",
                    linkName(ingress), ingress.peerId, msg.subFunc, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId);
                return;
            }

            // a retransmission of a request still being relayed is sent on again unchanged, under the transaction ID it
            //  was relayed with; anything else reusing the sender's transaction is dropped
            for (const auto& entry : m_interestRelay) {
                const InterestRelay& open = entry.second;
                if (open.ingress == ingress && open.ingressTxnId == msg.txnId && open.subFunc == msg.subFunc) {
                    if (open.received == request && !open.bytes.empty() && open.egress.valid()) {
                        LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u retransmitted interest subFunc = $%02X, txnId = %08X, relayed again to %s %u",
                            linkName(ingress), ingress.peerId, msg.subFunc, msg.txnId, linkName(open.egress), open.egress.peerId);
                        queueRoamingSend(actions, m_host, open.egress, msg.subFunc, open.bytes.data(), (uint32_t)open.bytes.size());
                    }
                    return;
                }
            }

            if (!reg) {
                m_interestTransit.erase(key);
            }

            do {
                m_nextTxnId++;
            } while (m_nextTxnId == 0U);

            SuppDataInterestMessage fwd = msg;
            fwd.txnId = m_nextTxnId;
            fwd.hopCount = hops;

            InterestRelay relay;
            relay.ingress = ingress;
            relay.ingressTxnId = msg.txnId;
            relay.subFunc = msg.subFunc;
            relay.sgid = msg.sgid;
            relay.serving = msg.serving;
            relay.sentMs = nowMs;
            relay.received = request;
            relay.egress = egress;
            if (!encodeInterest(egress, fwd, relay.bytes)) {
                return;
            }

            m_interestRelay[HopKey(egress.key(), m_nextTxnId)] = relay;
            queueRoamingSend(actions, m_host, egress, fwd.subFunc, relay.bytes.data(), (uint32_t)relay.bytes.size());
            return;
        }

        if (!reg) {
            auto it = m_interestHome.find(key);
            if (it != m_interestHome.end() && it->second.link == ingress) {
                m_interestHome.erase(it);
                rsp.result = SuppDataInterestResult::SUCCESS;
            }
            else {
                rsp.result = SuppDataInterestResult::MME_OBJ_NOT_REG_AT_SERV;
            }

            LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u group SD interest deregistration, group $%05X.$%03X.$%04X, serving = $%05X.$%03X.%u, result = $%02X",
                linkName(ingress), ingress.peerId, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.serving.netId, msg.serving.sysId,
                msg.serving.rfssId, rsp.result);
            answerInterest(actions, ingress, request, msg.subFunc, rsp, nowMs);
            return;
        }

        // group home: the group must be homed here (BACA 5.5.1(2b)); the serving RFSS must hold a group Serving
        //  Registration for it over the same link (local authorization policy, BACA 5.5.1(2c))
        bool authorized = false;
        if (groupHomed) {
            for (const P25RoamingService::GroupHomeRecord& rec : m_roaming->groupServingLinks(msg.sgid)) {
                if (rec.serving == msg.serving && rec.link == ingress) {
                    authorized = true;
                }
            }
        }

        if (!groupHomed) {
            rsp.result = SuppDataInterestResult::MME_OBJECT_UNKNOWN;
        }
        else if (!authorized) {
            rsp.result = SuppDataInterestResult::MME_OBJECT_REG_DISALLOWED;
        }
        else {
            InterestRecord rec;
            rec.sgid = msg.sgid;
            rec.serving = msg.serving;
            rec.link = ingress;
            rec.expiresAtMs = nowMs + ((uint64_t)ROAM_DEFAULT_EXPIRES * 1000U);
            m_interestHome[key] = rec;

            rsp.result = SuppDataInterestResult::SUCCESS;
            rsp.expires = ROAM_DEFAULT_EXPIRES;
        }

        LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u group SD interest registration, group $%05X.$%03X.$%04X, serving = $%05X.$%03X.%u, result = $%02X",
            linkName(ingress), ingress.peerId, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.serving.netId, msg.serving.sysId,
            msg.serving.rfssId, rsp.result);
        answerInterest(actions, ingress, request, msg.subFunc, rsp, nowMs);
        return;
    }

    case NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP:
    case NET_SUBFUNC::ROAM_SD_INTEREST_DEREG_RSP:
    {
        // the answer to a relayed request goes back to its sender
        auto relay = m_interestRelay.find(HopKey(ingress.key(), msg.txnId));
        if (relay != m_interestRelay.end()) {
            // a registration sent again on behalf of a serving RFSS behind another link renews the transit record only
            if (!relay->second.ingress.valid()) {
                auto held = m_interestTransit.find(key);
                if (held != m_interestTransit.end() && msg.subFunc == NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP &&
                    msg.result == SuppDataInterestResult::SUCCESS) {
                    held->second.expiresAtMs = nowMs + ((uint64_t)msg.expires * 1000U);
                }

                LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u group SD interest sent again for serving = $%05X.$%03X.%u, group $%05X.$%03X.$%04X, result = $%02X",
                    linkName(ingress), ingress.peerId, msg.serving.netId, msg.serving.sysId, msg.serving.rfssId, msg.sgid.netId, msg.sgid.sysId,
                    msg.sgid.groupId, msg.result);
                m_interestRelay.erase(relay);
                return;
            }

            if (msg.subFunc == NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP && msg.result == SuppDataInterestResult::SUCCESS) {
                InterestRecord rec;
                rec.sgid = msg.sgid;
                rec.serving = msg.serving;
                rec.link = relay->second.ingress;
                rec.expiresAtMs = nowMs + ((uint64_t)msg.expires * 1000U);
                rec.resyncsSeen = m_roaming->groupResyncs(msg.sgid, msg.serving);
                m_interestTransit[key] = rec;
            }

            SuppDataInterestMessage rsp = msg;
            rsp.txnId = relay->second.ingressTxnId;
            rsp.hopCount = ROAM_DEFAULT_HOP_COUNT;
            answerInterest(actions, relay->second.ingress, relay->second.received, relay->second.subFunc, rsp, nowMs);
            m_interestRelay.erase(relay);
            return;
        }

        if (msg.subFunc == NET_SUBFUNC::ROAM_SD_INTEREST_DEREG_RSP) {
            // any answer completes this FNE's own deregistration
            auto dereg = m_interestDeregs.find(msg.txnId);
            if (dereg != m_interestDeregs.end() && dereg->second.link == ingress) {
                m_interestDeregs.erase(dereg);
            }
            return;
        }

        auto it = m_interestServing.find(msg.sgid.pack());
        if (it == m_interestServing.end() || it->second.txnId != msg.txnId || it->second.link != ingress) {
            LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u interest response matches no request, txnId = %08X, dropped", linkName(ingress),
                ingress.peerId, msg.txnId);
            return;
        }

        InterestServing& rec = it->second;
        rec.txnId = 0U;
        rec.resend.stop();
        switch (msg.result) {
        case SuppDataInterestResult::SUCCESS:
        {
            const uint64_t expiresMs = (uint64_t)msg.expires * 1000U;
            rec.state = SdInterestState::REGISTERED;
            rec.homeLink = ingress;
            rec.expiresAtMs = nowMs + expiresMs;
            rec.refreshAtMs = nowMs + ((expiresMs * ROAM_REFRESH_PERCENT) / 100U);
            break;
        }
        case SuppDataInterestResult::MME_OBJECT_UNKNOWN:
            rec.state = SdInterestState::UNKNOWN;
            break;
        default:
            rec.state = SdInterestState::STOPPED;
            break;
        }

        LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u group SD interest for group $%05X.$%03X.$%04X, result = $%02X, state = %u",
            linkName(ingress), ingress.peerId, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.result, rec.state);
        return;
    }

    default:
        return;
    }
}

/* Allocates a transaction ID not in use as a leg on a link. */

uint32_t P25RoamingSuppDataService::allocateTxnId(const P25RoamingLink& link)
{
    while (true) {
        m_nextTxnId++;
        if (m_nextTxnId == 0U) {
            continue;
        }

        if (m_byNext.find(HopKey(link.key(), m_nextTxnId)) == m_byNext.end()) {
            return m_nextTxnId;
        }
    }
}

/* Stores a new transaction and indexes its upstream hop and tag. */

uint64_t P25RoamingSuppDataService::storeTxn(const Txn& txn, const TagKey& tag)
{
    const uint64_t id = ++m_nextRecordId;
    m_txns[id] = txn;
    m_byPrev[HopKey(txn.prev.key(), txn.prevTxnId)] = id;
    m_byTag[tag] = id;
    return id;
}

/* Removes a transaction and its index entries. */

void P25RoamingSuppDataService::eraseTxn(uint64_t id)
{
    auto it = m_txns.find(id);
    if (it == m_txns.end()) {
        return;
    }

    const Txn& txn = it->second;
    m_byPrev.erase(HopKey(txn.prev.key(), txn.prevTxnId));
    m_byTag.erase(TagKey(rfssKey(txn.req.tagRfss), txn.req.tagSeq, txn.req.targetRole, rfssKey(txn.req.serving)));
    for (const Leg& leg : txn.legs) {
        m_byNext.erase(HopKey(leg.link.key(), leg.txnId));
    }

    m_txns.erase(it);
}

/* Adds a leg to a transaction and queues its request. */

void P25RoamingSuppDataService::addLeg(ActionList& actions, uint64_t id, const P25RoamingLink& link, bool host, uint8_t targetRole,
    uint8_t hopCount, const RfssIdentity& serving, uint64_t nowMs)
{
    Txn& txn = m_txns[id];

    Leg leg;
    leg.link = link;
    leg.txnId = allocateTxnId(link);
    leg.host = host;
    leg.deadlineMs = host ? (nowMs + ROAM_SD_LOCAL_TIMEOUT_MS) : 0U;
    m_byNext[HopKey(link.key(), leg.txnId)] = id;

    SuppDataMessage req = txn.req;
    req.subFunc = NET_SUBFUNC::ROAM_SD_REQ;
    req.hopCount = hopCount;
    req.txnId = leg.txnId;
    req.targetRole = targetRole;
    req.serving = serving;
    req.result = 0U;

    // kept so that a retransmission to this FNE goes on along the same leg with the same bytes
    encodeMessage(link, req, leg.bytes);
    txn.legs.push_back(leg);
    if (!txn.legs.back().bytes.empty()) {
        queueRoamingSend(actions, m_host, link, req.subFunc, txn.legs.back().bytes.data(), (uint32_t)txn.legs.back().bytes.size());
    }
}

/* Sends the final response of a transaction upstream and starts its linger time. */

void P25RoamingSuppDataService::answer(ActionList& actions, Txn& txn, uint8_t result, const SuppDataMessage* from, uint64_t nowMs)
{
    SuppDataMessage rsp = txn.req;
    rsp.subFunc = NET_SUBFUNC::ROAM_SD_RSP;
    rsp.hopCount = ROAM_DEFAULT_HOP_COUNT;
    rsp.txnId = txn.prevTxnId;
    rsp.targetRole = 0U;
    rsp.result = result;
    rsp.serving = RfssIdentity();
    rsp.paramLen = 0U;
    if (from != nullptr && result == SuppDataResult::SUCCESS) {
        rsp.paramLen = from->paramLen;
        ::memcpy(rsp.params, from->params, from->paramLen);
    }

    // a request this FNE originated ends here, with no upstream hop to answer
    if (txn.origin) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING SD, own %s ended, tag = $%05X.$%03X.%u/%08X, dst = $%05X.$%03X.$%06X, result = $%02X",
            P25RoamingSuppData::functionName(txn.req.function), txn.req.tagRfss.netId, txn.req.tagRfss.sysId, txn.req.tagRfss.rfssId,
            txn.req.tagSeq, txn.req.destUnit.netId, txn.req.destUnit.sysId, txn.req.destUnit.unitId, result);
        txn.answered = true;
        txn.answer = rsp;
        txn.lingerUntilMs = nowMs + ROAM_SD_LINGER_MS;
        return;
    }

    LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u answered, %s, tag = $%05X.$%03X.%u/%08X, result = $%02X", linkName(txn.prev),
        txn.prev.peerId, P25RoamingSuppData::functionName(txn.req.function), txn.req.tagRfss.netId, txn.req.tagRfss.sysId,
        txn.req.tagRfss.rfssId, txn.req.tagSeq, result);

    // kept beyond the linger time so that a late retransmission of the request is answered again, not delivered again
    std::vector<uint8_t> bytes;
    if (encodeMessage(txn.prev, rsp, bytes)) {
        if (!txn.received.empty()) {
            m_requestAnswers.store(txn.prev.key(), NET_SUBFUNC::ROAM_SD_REQ, txn.received, rsp.subFunc, bytes.data(), (uint32_t)bytes.size(), nowMs);
        }
        queueRoamingSend(actions, m_host, txn.prev, rsp.subFunc, bytes.data(), (uint32_t)bytes.size());
    }

    txn.answered = true;
    txn.answer = rsp;
    txn.lingerUntilMs = nowMs + ROAM_SD_LINGER_MS;
}

/* Sends a secondary response to every leg of a transaction still waiting. */

void P25RoamingSuppDataService::sendSecondaries(ActionList& actions, Txn& txn, uint8_t result, const SuppDataMessage* from)
{
    for (const Leg& leg : txn.legs) {
        if (leg.state != LEG_PENDING && leg.state != LEG_ERROR) {
            continue;
        }

        SuppDataMessage srsp = txn.req;
        srsp.subFunc = NET_SUBFUNC::ROAM_SD_SRSP;
        srsp.hopCount = ROAM_DEFAULT_HOP_COUNT;
        srsp.txnId = leg.txnId;
        srsp.targetRole = 0U;
        srsp.result = result;
        srsp.serving = RfssIdentity();
        srsp.paramLen = 0U;
        if (from != nullptr && result == SuppDataResult::SUCCESS) {
            srsp.paramLen = from->paramLen;
            ::memcpy(srsp.params, from->params, from->paramLen);
        }

        queueSend(actions, leg.link, srsp);
    }
}

/* Answers a transaction once every leg has answered or failed. */

void P25RoamingSuppDataService::evaluate(ActionList& actions, Txn& txn, uint64_t nowMs)
{
    if (txn.answered) {
        return;
    }

    bool anyError = false, anyRejected = false;
    uint8_t lastError = 0U, lastRejected = 0U;
    for (const Leg& leg : txn.legs) {
        switch (leg.state) {
        case LEG_PENDING:
            return;
        case LEG_SUCCESS:
            return;
        case LEG_ERROR:
            anyError = true;
            lastError = leg.result;
            break;
        case LEG_REJECTED:
            anyRejected = true;
            lastRejected = leg.result;
            break;
        default:
            break;
        }
    }

    if ((txn.roles & ROLE_DEST_HOME) != 0U) {
        // every serving RFSS answered unsuccessfully: the last unsuccessful SD response goes back, and the servings that
        //  sent one are settled (BACD 5.4.3(5c)); with no SD response at all, the request failed in transport
        //  (BACD 5.4.3(3b))
        if (anyError) {
            answer(actions, txn, lastError, nullptr, nowMs);
            sendSecondaries(actions, txn, lastError, nullptr);
        }
        else {
            answer(actions, txn, anyRejected ? SuppDataResult::SDE_TRANSPORT_FAILURE : SuppDataResult::SDE_DOWNSTREAM_TIMEOUT, nullptr, nowMs);
        }
        return;
    }

    // destination serving: no site host delivered (BACD 5.4.4); a host that does not hold the SU is reported as such
    if (!anyError && anyRejected) {
        answer(actions, txn, lastRejected, nullptr, nowMs);
    }
    else {
        answer(actions, txn, SuppDataResult::SDE_UNSUCCESSFUL_FWD, nullptr, nowMs);
    }
}

/* Queues a hop-level rejection of a request back on its arrival link. */

void P25RoamingSuppDataService::queueReject(ActionList& actions, const P25RoamingLink& link, const SuppDataMessage& request, uint8_t result) const
{
    LogInfoEx(LOG_MASTER, "P25 ROAMING SD, %s %u request refused, %s, tag = $%05X.$%03X.%u/%08X, result = $%02X", linkName(link), link.peerId,
        P25RoamingSuppData::functionName(request.function), request.tagRfss.netId, request.tagRfss.sysId, request.tagRfss.rfssId,
        request.tagSeq, result);

    SuppDataMessage rsp = request;
    rsp.subFunc = NET_SUBFUNC::ROAM_SD_RSP;
    rsp.hopCount = ROAM_DEFAULT_HOP_COUNT;
    rsp.targetRole = 0U;
    rsp.result = result;
    rsp.serving = RfssIdentity();
    rsp.paramLen = 0U;
    queueSend(actions, link, rsp);
}

/* Queues an encoded SD_REQ, SD_RSP or SD_SRSP for sending after the lock is released. */

void P25RoamingSuppDataService::queueSend(ActionList& actions, const P25RoamingLink& link, const SuppDataMessage& msg) const
{
    std::vector<uint8_t> bytes;
    if (encodeMessage(link, msg, bytes)) {
        queueRoamingSend(actions, m_host, link, msg.subFunc, bytes.data(), (uint32_t)bytes.size());
    }
}

/* Encodes an SD_REQ, SD_RSP or SD_SRSP in the version negotiated on a link. */

bool P25RoamingSuppDataService::encodeMessage(const P25RoamingLink& link, const SuppDataMessage& msg, std::vector<uint8_t>& bytes) const
{
    uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
    SuppDataMessage out = msg;
    out.version = m_roaming->linkVersion(link);
    const uint32_t len = P25RoamingSuppData::encode(out, buffer, MSG_ROAM_SD_MAX_LEN);
    if (len == 0U) {
        LogError(LOG_MASTER, "P25 ROAMING SD, failed to encode subFunc = $%02X, txnId = %08X", msg.subFunc, msg.txnId);
        bytes.clear();
        return false;
    }

    bytes.assign(buffer, buffer + len);
    return true;
}

/* Queues an encoded Group SD interest registration message for sending after the lock is released. */

void P25RoamingSuppDataService::queueInterest(ActionList& actions, const P25RoamingLink& link, const SuppDataInterestMessage& msg) const
{
    std::vector<uint8_t> bytes;
    if (encodeInterest(link, msg, bytes)) {
        queueRoamingSend(actions, m_host, link, msg.subFunc, bytes.data(), (uint32_t)bytes.size());
    }
}

/* Encodes a Group SD interest registration message in the version negotiated on a link. */

bool P25RoamingSuppDataService::encodeInterest(const P25RoamingLink& link, const SuppDataInterestMessage& msg, std::vector<uint8_t>& bytes) const
{
    uint8_t buffer[MSG_ROAM_SD_INTEREST_REG_RSP_LEN];
    SuppDataInterestMessage out = msg;
    out.version = m_roaming->linkVersion(link);
    const uint32_t len = P25RoamingSuppData::encodeInterest(out, buffer, MSG_ROAM_SD_INTEREST_REG_RSP_LEN);
    if (len == 0U) {
        LogError(LOG_MASTER, "P25 ROAMING SD, failed to encode subFunc = $%02X, txnId = %08X", msg.subFunc, msg.txnId);
        bytes.clear();
        return false;
    }

    bytes.assign(buffer, buffer + len);
    return true;
}

/* Sends a Group SD interest answer, keeping it for a retransmission of the request. */

void P25RoamingSuppDataService::answerInterest(ActionList& actions, const P25RoamingLink& ingress, const std::vector<uint8_t>& request,
    uint8_t requestSubFunc, const SuppDataInterestMessage& rsp, uint64_t nowMs)
{
    std::vector<uint8_t> bytes;
    if (!encodeInterest(ingress, rsp, bytes)) {
        return;
    }

    if (!request.empty()) {
        m_interestAnswers.store(ingress.key(), requestSubFunc, request, rsp.subFunc, bytes.data(), (uint32_t)bytes.size(), nowMs);
    }

    queueRoamingSend(actions, m_host, ingress, rsp.subFunc, bytes.data(), (uint32_t)bytes.size());
}

/* Queues showing an emergency alarm or its cancellation that another system raised to this FNE's own peers. */

void P25RoamingSuppDataService::queueEmergency(ActionList& actions, const SuppDataMessage& msg, const std::vector<uint32_t>& hostPeers) const
{
    if (msg.function != SuppDataFunction::EMERG_ALARM && msg.function != SuppDataFunction::EMERG_ALARM_CANCEL &&
        msg.function != SuppDataFunction::GROUP_EMERG_CANCEL) {
        return;
    }

    // An alarm raised at one of this system's sites reached this FNE's peers as a trunking block when it was raised. A
    //  group emergency cancellation is never sent as a trunking block, so it is shown wherever it is delivered
    //  (BACA-B-1 6.6.8; TIA-102.AABD-B 11.3.4.1 lets the FNE tell its consoles).
    uint32_t netId = 0U, sysId = 0U;
    m_roaming->identity(netId, sysId);
    if (msg.function != SuppDataFunction::GROUP_EMERG_CANCEL && msg.tagRfss.netId == netId && msg.tagRfss.sysId == sysId) {
        return;
    }

    P25RoamingSuppDataHost* sdHost = m_sdHost;
    actions.push_back([sdHost, msg, hostPeers]() {
        sdHost->groupEmergency(msg, hostPeers);
    });
}

/* Starts a pending Radio Uninhibit of an own unit again toward the serving RFSS of its home registration. */

void P25RoamingSuppDataService::originateUninhibit(ActionList& actions, const SUID& unit, uint64_t nowMs)
{
    uint32_t netId = 0U, sysId = 0U;
    if (!m_roaming->identity(netId, sysId) || unit.netId != netId || unit.sysId != sysId) {
        return;
    }

    // one uninhibit of a unit at a time: one still open here, from a console or an earlier registration, covers this one
    for (const auto& entry : m_txns) {
        const Txn& open = entry.second;
        if (!open.answered && (open.roles & ROLE_DEST_HOME) != 0U && !open.req.groupDest && open.req.destUnit == unit &&
            open.req.function == SuppDataFunction::RADIO_UNINHIBIT) {
            LogInfoEx(LOG_MASTER, "P25 ROAMING SD, pending Radio Uninhibit already in progress, dst = $%05X.$%03X.$%06X", unit.netId,
                unit.sysId, unit.unitId);
            return;
        }
    }

    // an inhibit or an acknowledgement since the registration ended the pending condition
    if (!m_roaming->isUninhibitPending(unit.unitId)) {
        return;
    }

    P25RoamingService::HomeRecord home;
    if (!m_roaming->homeRecord(unit, home) || !m_roaming->isLinkCapable(home.link)) {
        LogWarning(LOG_MASTER, "P25 ROAMING SD, pending Radio Uninhibit not started, unit registered nowhere, dst = $%05X.$%03X.$%06X",
            unit.netId, unit.sysId, unit.unitId);
        return;
    }

    // the tag sequence of a request this FNE originates is never zero
    do {
        ++m_nextTagSeq;
    } while (m_nextTagSeq == 0U);

    Txn txn;
    txn.req.subFunc = NET_SUBFUNC::ROAM_SD_REQ;
    txn.req.hopCount = ROAM_DEFAULT_HOP_COUNT;
    txn.req.tagSeq = m_nextTagSeq;
    txn.req.tagRfss = ownServing();
    txn.req.source.netId = netId;
    txn.req.source.sysId = sysId;
    txn.req.source.unitId = SD_FIRST_FNE_UNIT_ID;
    txn.req.destUnit = unit;
    txn.req.function = SuppDataFunction::RADIO_UNINHIBIT;
    txn.req.targetRole = SuppDataRole::CALLED_HOME;
    txn.prevTxnId = txn.req.tagSeq;
    txn.timer = TIMER_CALLED_HOME;
    txn.deadlineMs = nowMs + ROAM_SD_CALLED_HOME_TIMEOUT_MS;
    txn.origin = true;

    // the request is delivered as the destination home delivers any r-uinh: to the serving FNE, or to a site host
    const bool host = !isFneLink(home.link);
    txn.roles = ROLE_DEST_HOME | (host ? ROLE_DEST_SERVING : 0U);

    const TagKey tag(rfssKey(txn.req.tagRfss), txn.req.tagSeq, txn.req.targetRole, rfssKey(txn.req.serving));
    if (m_byTag.find(tag) != m_byTag.end()) {
        return;
    }

    LogInfoEx(LOG_MASTER, "P25 ROAMING SD, pending Radio Uninhibit started again, tag = $%05X.$%03X.%u/%08X, dst = $%05X.$%03X.$%06X, serving = $%05X.$%03X RFSS $%02X",
        txn.req.tagRfss.netId, txn.req.tagRfss.sysId, txn.req.tagRfss.rfssId, txn.req.tagSeq, unit.netId, unit.sysId, unit.unitId,
        home.serving.netId, home.serving.sysId, home.serving.rfssId);

    const uint64_t id = storeTxn(txn, tag);
    addLeg(actions, id, home.link, host, SuppDataRole::CALLED_SERVING, ROAM_DEFAULT_HOP_COUNT, RfssIdentity(), nowMs);
    m_txns[id].resend.start(nowMs);
}

/* Checks whether a function is still delivered to a radio inhibited unit. */

bool P25RoamingSuppDataService::reachesInhibited(uint8_t function)
{
    return function == SuppDataFunction::RADIO_UNINHIBIT || function == SuppDataFunction::RADIO_CHECK ||
        function == SuppDataFunction::RADIO_DETACH;
}

/* Checks whether a function is radio inhibit or radio uninhibit. */

bool P25RoamingSuppDataService::isInhibitFunction(uint8_t function)
{
    return function == SuppDataFunction::RADIO_INHIBIT || function == SuppDataFunction::RADIO_UNINHIBIT;
}

/* Checks whether a function is one another system may request only when listed. */

bool P25RoamingSuppDataService::isGatedFunction(uint8_t function)
{
    return isInhibitFunction(function) || function == SuppDataFunction::RADIO_DETACH ||
        function == SuppDataFunction::INDIV_REGROUP || function == SuppDataFunction::INDIV_REGROUP_CANCEL ||
        function == SuppDataFunction::RADIO_UNIT_MONITOR;
}

/* Checks whether a request for a gated function for one of this system's units is accepted. */

bool P25RoamingSuppDataService::inhibitRequestAccepted(const P25RoamingLink& ingress, bool ingressFne, const SuppDataMessage& msg,
    const View& view, uint8_t roles) const
{
    // a unit of this system: the calling home checks passed here (RID ACL, and a registration from this system's site
    //  or over the link its home registration names); a request naming one of our units as its source but asking
    //  this FNE for the destination home role directly comes from another system and is not one of ours
    if (view.srcOwn) {
        return (roles & ROLE_CALLING_HOME) != 0U;
    }

    // a unit of another system: that system must be configured, and the request must arrive on the link toward it.
    //  The source identity is stated by the sending FNE; only the arrival link is known to this FNE.
    if (!ingressFne || m_inhibitSystems.find(SUID::systemKey(msg.source.netId, msg.source.sysId)) == m_inhibitSystems.end()) {
        return false;
    }

    P25RoamingLink toward;
    return m_roaming->systemLink(msg.source.netId, msg.source.sysId, toward) && toward == ingress;
}

/* Checks whether a request names this system's General FNE address as its source. */

bool P25RoamingSuppDataService::isOperatorSource(const SUID& source, uint32_t netId, uint32_t sysId)
{
    return source.netId == netId && source.sysId == sysId && source.unitId == SD_FIRST_FNE_UNIT_ID;
}

/* Checks whether a request with this system's General FNE address as its source is an operator's request taken here. */

bool P25RoamingSuppDataService::operatorRequestAccepted(const P25RoamingLink& ingress, bool ingressFne, const SuppDataMessage& msg) const
{
    // a host of this system (bound to its link), listed by peer ID, for radio inhibit or uninhibit of a unit only
    if (ingressFne || ingress.upstream || m_operatorPeers.find(ingress.peerId) == m_operatorPeers.end()) {
        return false;
    }

    return !msg.groupDest && isInhibitFunction(msg.function);
}

/* Queues the warning for a refused request for a gated function. */

void P25RoamingSuppDataService::queueInhibitRefusal(ActionList& actions, const P25RoamingLink& ingress, const SuppDataMessage& msg,
    uint8_t result) const
{
    const P25RoamingLink link = ingress;
    const SUID src = msg.source;
    const SUID dst = msg.destUnit;
    const uint8_t function = msg.function;
    const uint8_t role = msg.targetRole;
    P25RoamingServiceHost* host = m_host;
    actions.push_back([host, link, src, dst, function, role, result]() {
        uint32_t suppressed = 0U;
        if (host->ingressDropWarn(link.peerId, suppressed)) {
            LogWarning(LOG_MASTER, "P25 ROAMING SD, %s %u %s refused, role %u, requester system $%05X.$%03X, src = $%05X.$%03X.$%06X, dst = $%05X.$%03X.$%06X, result = $%02X, suppressed = %u",
                linkName(link), link.peerId, P25RoamingSuppData::functionName(function), role, src.netId, src.sysId, src.netId, src.sysId,
                src.unitId, dst.netId, dst.sysId, dst.unitId, result, suppressed);
        }
    });
}

/* Polls the triggers of this FNE's Group SD interest registrations and runs their timers. */

void P25RoamingSuppDataService::interestClock(ActionList& actions, uint64_t nowMs)
{
    const RfssIdentity serving = ownServing();
    if (serving.netId == 0U) {
        return;
    }

    // the trigger: a registered group Serving Registration with members at this FNE's sites makes those sites Tracking
    //  RFSSs of the group (BACA-B-1 1.4), which register Group SD interest to receive group supplementary data
    std::map<uint64_t, SGID> triggers;
    for (const SGID& sgid : m_roaming->registeredGroupsWithMembers()) {
        triggers[sgid.pack()] = sgid;
    }

    // interest that ended is deregistered (BACA 5.5.4); a refused or unknown entry is forgotten so a new trigger retries
    for (auto it = m_interestServing.begin(); it != m_interestServing.end();) {
        if (triggers.find(it->first) != triggers.end()) {
            ++it;
            continue;
        }

        InterestServing& rec = it->second;
        if ((rec.state == SdInterestState::REGISTERED || rec.state == SdInterestState::REGISTERING) && rec.link.valid()) {
            SuppDataInterestMessage dereg;
            dereg.subFunc = NET_SUBFUNC::ROAM_SD_INTEREST_DEREG;
            do {
                m_nextTxnId++;
            } while (m_nextTxnId == 0U);
            dereg.txnId = m_nextTxnId;
            dereg.sgid = rec.sgid;
            dereg.serving = serving;

            // retransmitted unchanged until answered or timed out (BACA-B-2 5.5 Gen Req 1)
            InterestDereg open;
            open.link = rec.link;
            open.sentMs = nowMs;
            if (encodeInterest(rec.link, dereg, open.bytes)) {
                open.resend.start(nowMs);
                queueRoamingSend(actions, m_host, rec.link, dereg.subFunc, open.bytes.data(), (uint32_t)open.bytes.size());
                m_interestDeregs[dereg.txnId] = open;
            }
        }

        it = m_interestServing.erase(it);
    }

    for (const auto& trigger : triggers) {
        if (m_interestServing.find(trigger.first) == m_interestServing.end()) {
            InterestServing rec;
            rec.sgid = trigger.second;
            rec.resyncsSeen = m_roaming->groupResyncs(trigger.second, serving);
            m_interestServing[trigger.first] = rec;
            interestSend(actions, m_interestServing[trigger.first], serving, nowMs);
        }
    }

    // open requests are retransmitted unchanged until answered or timed out (BACA-B-2 5.5 Gen Req 1, Table 58)
    for (auto& entry : m_interestServing) {
        InterestServing& rec = entry.second;
        if (rec.txnId != 0U && !rec.bytes.empty() && rec.resend.due(nowMs) && m_roaming->isLinkCapable(rec.link)) {
            queueRoamingSend(actions, m_host, rec.link, NET_SUBFUNC::ROAM_SD_INTEREST_REG, rec.bytes.data(), (uint32_t)rec.bytes.size());
        }
    }

    for (auto it = m_interestDeregs.begin(); it != m_interestDeregs.end();) {
        if (nowMs >= it->second.sentMs + ROAM_DEFAULT_HOME_TIMEOUT_MS) {
            it = m_interestDeregs.erase(it);
            continue;
        }

        if (it->second.resend.due(nowMs) && m_roaming->isLinkCapable(it->second.link)) {
            queueRoamingSend(actions, m_host, it->second.link, NET_SUBFUNC::ROAM_SD_INTEREST_DEREG, it->second.bytes.data(),
                (uint32_t)it->second.bytes.size());
        }
        ++it;
    }

    for (auto& entry : m_interestRelay) {
        InterestRelay& relay = entry.second;
        if (!relay.ingress.valid() && relay.resend.due(nowMs) && m_roaming->isLinkCapable(relay.egress)) {
            queueRoamingSend(actions, m_host, relay.egress, relay.subFunc, relay.bytes.data(), (uint32_t)relay.bytes.size());
        }
    }

    interestResync(actions, serving, nowMs);
    m_interestAnswers.expire(nowMs);

    for (auto& entry : m_interestServing) {
        InterestServing& rec = entry.second;
        switch (rec.state) {
        case SdInterestState::REGISTERING:
            if (rec.txnId != 0U && nowMs >= rec.sentMs + ROAM_DEFAULT_HOME_TIMEOUT_MS) {
                rec.state = SdInterestState::UNREACHABLE;
                rec.txnId = 0U;
                rec.retryAtMs = nowMs + ROAM_RETRY_TIME_MS;
            }
            break;
        case SdInterestState::UNREACHABLE:
            if (nowMs >= rec.retryAtMs) {
                interestSend(actions, rec, serving, nowMs);
            }
            break;
        case SdInterestState::REGISTERED:
            if (rec.txnId != 0U && nowMs >= rec.sentMs + ROAM_DEFAULT_HOME_TIMEOUT_MS) {
                // an unanswered refresh: keep the registration until it lapses, retrying after RetryTime
                rec.txnId = 0U;
                rec.refreshAtMs = nowMs + ROAM_RETRY_TIME_MS;
            }

            if (nowMs >= rec.expiresAtMs) {
                rec.state = SdInterestState::UNREACHABLE;
                rec.txnId = 0U;
                rec.retryAtMs = nowMs;
            }
            else if (rec.txnId == 0U && nowMs >= rec.refreshAtMs) {
                interestSend(actions, rec, serving, nowMs);
            }
            break;
        default:
            break;
        }
    }

    // group home: a registration lapses at expiry, or with the group Serving Registration it depends on
    for (auto it = m_interestHome.begin(); it != m_interestHome.end();) {
        bool keep = nowMs < it->second.expiresAtMs;
        if (keep) {
            keep = false;
            for (const P25RoamingService::GroupHomeRecord& rec : m_roaming->groupServingLinks(it->second.sgid)) {
                if (rec.serving == it->second.serving && rec.link == it->second.link) {
                    keep = true;
                }
            }
        }

        it = keep ? std::next(it) : m_interestHome.erase(it);
    }

    for (auto it = m_interestTransit.begin(); it != m_interestTransit.end();) {
        it = (nowMs >= it->second.expiresAtMs) ? m_interestTransit.erase(it) : std::next(it);
    }

    for (auto it = m_interestRelay.begin(); it != m_interestRelay.end();) {
        it = (nowMs >= it->second.sentMs + ROAM_FNE_PENDING_TIMEOUT_MS) ? m_interestRelay.erase(it) : std::next(it);
    }
}

/* Sends this FNE's Group SD interest registration for a group. */

void P25RoamingSuppDataService::interestSend(ActionList& actions, InterestServing& rec, const RfssIdentity& serving, uint64_t nowMs)
{
    P25RoamingLink link;
    if (!m_roaming->systemLink(rec.sgid.netId, rec.sgid.sysId, link)) {
        rec.state = SdInterestState::UNREACHABLE;
        rec.txnId = 0U;
        rec.retryAtMs = nowMs + ROAM_RETRY_TIME_MS;
        return;
    }

    do {
        m_nextTxnId++;
    } while (m_nextTxnId == 0U);

    if (rec.state != SdInterestState::REGISTERED) {
        rec.state = SdInterestState::REGISTERING;
    }

    rec.link = link;
    rec.txnId = m_nextTxnId;
    rec.sentMs = nowMs;

    SuppDataInterestMessage reg;
    reg.subFunc = NET_SUBFUNC::ROAM_SD_INTEREST_REG;
    reg.txnId = rec.txnId;
    reg.sgid = rec.sgid;
    reg.serving = serving;
    if (encodeInterest(link, reg, rec.bytes)) {
        rec.resend.start(nowMs);
        queueRoamingSend(actions, m_host, link, reg.subFunc, rec.bytes.data(), (uint32_t)rec.bytes.size());
    }
}

/* Sends again the Group SD interest registrations whose group Serving Registration was sent again after a link came up. */

void P25RoamingSuppDataService::interestResync(ActionList& actions, const RfssIdentity& serving, uint64_t nowMs)
{
    // The group home holds an interest registration only while it holds the group Serving Registration it depends on
    //  (see handleInterest), so the interest is sent again only after the group's registration was sent again after a
    //  link came up and accepted: never before it, and at most once per such acceptance, however often the link flaps.
    uint32_t sent = 0U;
    for (auto& entry : m_interestServing) {
        InterestServing& rec = entry.second;
        if (sent >= ROAM_RESYNC_PER_TICK) {
            return;
        }

        const uint32_t resyncs = m_roaming->groupResyncs(rec.sgid, serving);
        if (resyncs == rec.resyncsSeen || rec.state != SdInterestState::REGISTERED || rec.txnId != 0U) {
            continue;
        }

        rec.resyncsSeen = resyncs;
        LogInfoEx(LOG_MASTER, "P25 ROAMING SD, group SD interest for group $%05X.$%03X.$%04X sent again after its group Serving Registration was renewed after link up",
            rec.sgid.netId, rec.sgid.sysId, rec.sgid.groupId);
        interestSend(actions, rec, serving, nowMs);
        ++sent;
    }

    for (auto& entry : m_interestTransit) {
        InterestRecord& rec = entry.second;
        if (sent >= ROAM_RESYNC_PER_TICK) {
            return;
        }

        const uint32_t resyncs = m_roaming->groupResyncs(rec.sgid, rec.serving);
        if (resyncs == rec.resyncsSeen) {
            continue;
        }

        rec.resyncsSeen = resyncs;
        P25RoamingLink egress;
        if (!m_roaming->systemLink(rec.sgid.netId, rec.sgid.sysId, egress) || egress == rec.link) {
            continue;
        }

        // sent in the name of the serving RFSS behind the other link, which the group home accepted from this link
        do {
            m_nextTxnId++;
        } while (m_nextTxnId == 0U);

        SuppDataInterestMessage reg;
        reg.subFunc = NET_SUBFUNC::ROAM_SD_INTEREST_REG;
        reg.txnId = m_nextTxnId;
        reg.sgid = rec.sgid;
        reg.serving = rec.serving;

        InterestRelay relay;
        relay.subFunc = reg.subFunc;
        relay.sgid = rec.sgid;
        relay.serving = rec.serving;
        relay.sentMs = nowMs;
        relay.egress = egress;
        if (!encodeInterest(egress, reg, relay.bytes)) {
            continue;
        }

        relay.resend.start(nowMs);
        m_interestRelay[HopKey(egress.key(), reg.txnId)] = relay;
        LogInfoEx(LOG_MASTER, "P25 ROAMING SD, group SD interest of serving = $%05X.$%03X.%u for group $%05X.$%03X.$%04X sent again to %s %u",
            rec.serving.netId, rec.serving.sysId, rec.serving.rfssId, rec.sgid.netId, rec.sgid.sysId, rec.sgid.groupId, linkName(egress),
            egress.peerId);
        queueRoamingSend(actions, m_host, egress, reg.subFunc, relay.bytes.data(), (uint32_t)relay.bytes.size());
        ++sent;
    }
}

/* Gets this FNE's serving RFSS identity. */

RfssIdentity P25RoamingSuppDataService::ownServing() const
{
    // the same identity P25RoamingService names in this FNE's group Serving Registrations
    RfssIdentity rfss;
    uint32_t netId = 0U, sysId = 0U;
    if (m_roaming->identity(netId, sysId)) {
        rfss = ownRfss(netId, sysId);
    }

    return rfss;
}
