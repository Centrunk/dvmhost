// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/SIPNonInviteTransaction.h"
#include "common/p25/issi/SIPTransactionKey.h"

#include <utility>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

namespace
{
    // timers count milliseconds
    const uint32_t TICKS_PER_SEC = 1000U;

    /* Tests whether a status code is provisional (1xx). */
    bool isProvisional(uint16_t status)
    {
        return status >= 100U && status <= 199U;
    }

    /* Tests whether a status code is a final response (200-699). */
    bool isFinal(uint16_t status)
    {
        return status >= 200U && status <= 699U;
    }
} // namespace

// ---------------------------------------------------------------------------
//  SIPNonInviteClient Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPNonInviteClient class. */

SIPNonInviteClient::SIPNonInviteClient(const SIPTimers& timers, Sender sender, uint32_t timeout) :
    m_state(TransactionState::TRYING),
    m_error(TransactionError::NONE),
    m_retransmissions(0U),
    m_timers(timers),
    m_sender(std::move(sender)),
    m_timeout((timeout == 0U) ? timers.transactionTimeout() : timeout),
    m_datagram(),
    m_started(false),
    m_interval(timers.getT1()),
    m_timerE(TICKS_PER_SEC),
    m_timerF(TICKS_PER_SEC),
    m_timerK(TICKS_PER_SEC)
{
    /* stub */
}

/* Sends the request and starts Timers E and F. */

bool SIPNonInviteClient::start(const SIPMessage& request)
{
    if (m_started || !m_sender || !request.isRequest())
        return false;

    // INVITE and ACK have their own transaction rules (RFC 3261 17.1.1)
    const std::string& method = request.getMethod();
    if (method == ISSI_SIP_INVITE || method == ISSI_SIP_ACK)
        return false;

    // A response can only be matched to the transaction through the top Via branch and the CSeq method
    // (RFC 3261 17.1.3), and the CSeq method must be the request's own (RFC 3261 8.1.1.5).
    SIPTransactionKey key;
    if (!SIPTransactionKey::forClient(request, key) || key.getMethod() != method)
        return false;

    std::string datagram;
    if (!request.encode(datagram))
        return false;

    m_datagram = datagram;
    m_started = true;
    m_interval = m_timers.getT1();
    m_timerE.start(0U, m_interval);
    m_timerF.start(0U, m_timeout);

    return send();
}

/* Processes a response matched to this transaction. */

bool SIPNonInviteClient::receive(const SIPMessage& response)
{
    if (!m_started || response.isRequest())
        return false;

    uint16_t status = response.getStatusCode();
    switch (m_state) {
    case TransactionState::TRYING:
    case TransactionState::PROCEEDING:
        if (isProvisional(status)) {
            // retransmission continues, at T2 once Timer E next fires (RFC 3261 17.1.2.2)
            m_state = TransactionState::PROCEEDING;
            return true;
        }

        if (isFinal(status)) {
            m_timerE.stop();
            m_timerF.stop();
            m_state = TransactionState::COMPLETED;
            m_timerK.start(0U, m_timers.getT4());
            return true;
        }

        return false;

    default:
        // COMPLETED absorbs retransmitted responses; TERMINATED has nothing left to deliver
        return false;
    }
}

/* Advances the transaction's timers. */

void SIPNonInviteClient::clock(uint32_t ms)
{
    if (!m_started || m_state == TransactionState::TERMINATED)
        return;

    m_timerE.clock(ms);
    m_timerF.clock(ms);
    m_timerK.clock(ms);

    if (m_state == TransactionState::COMPLETED) {
        if (m_timerK.hasExpired())
            terminate(TransactionError::NONE);
        return;
    }

    // Timer F is checked first: a request is not retransmitted once the transaction has timed out
    if (m_timerF.hasExpired()) {
        terminate(TransactionError::TIMEOUT);
        return;
    }

    if (m_timerE.hasExpired()) {
        m_interval = (m_state == TransactionState::PROCEEDING) ? m_timers.getT2() :
            m_timers.nextInterval(m_interval, true);
        m_timerE.start(0U, m_interval);

        m_retransmissions++;
        send();
    }
}

// ---------------------------------------------------------------------------
//  SIPNonInviteClient Private Class Members
// ---------------------------------------------------------------------------

/* Sends the stored request. */

bool SIPNonInviteClient::send()
{
    if (m_sender(m_datagram))
        return true;

    // RFC 3261 17.1.4: a transport failure ends the transaction and is reported to the transaction user
    terminate(TransactionError::TRANSPORT);
    return false;
}

/* Terminates the transaction. */

void SIPNonInviteClient::terminate(TransactionError::E error)
{
    m_timerE.stop();
    m_timerF.stop();
    m_timerK.stop();

    m_state = TransactionState::TERMINATED;
    m_error = error;
}

// ---------------------------------------------------------------------------
//  SIPNonInviteServer Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPNonInviteServer class. */

SIPNonInviteServer::SIPNonInviteServer(const SIPTimers& timers, Sender sender) :
    m_state(TransactionState::TRYING),
    m_error(TransactionError::NONE),
    m_lastStatus(0U),
    m_timers(timers),
    m_sender(std::move(sender)),
    m_datagram(),
    m_timerJ(TICKS_PER_SEC),
    m_unanswered(TICKS_PER_SEC)
{
    m_unanswered.start(0U, m_timers.transactionTimeout());
}

/* Sends a response of the transaction user. */

bool SIPNonInviteServer::respond(const SIPMessage& response)
{
    // RFC 3261 17.2.2: responses after the final one are discarded
    if (m_state != TransactionState::TRYING && m_state != TransactionState::PROCEEDING)
        return false;
    if (!m_sender || response.isRequest())
        return false;

    uint16_t status = response.getStatusCode();
    if (!isProvisional(status) && !isFinal(status))
        return false;

    std::string datagram;
    if (!response.encode(datagram))
        return false;

    m_datagram = datagram;
    m_lastStatus = status;

    if (isProvisional(status)) {
        m_state = TransactionState::PROCEEDING;
    }
    else {
        m_unanswered.stop();
        m_state = TransactionState::COMPLETED;
        m_timerJ.start(0U, m_timers.transactionTimeout());
    }

    return send();
}

/* Processes a retransmission of the request. */

void SIPNonInviteServer::receiveRetransmission()
{
    // in TRYING there is nothing to answer with yet, and the retransmission is discarded (RFC 3261 17.2.2)
    if (m_state == TransactionState::PROCEEDING || m_state == TransactionState::COMPLETED)
        send();
}

/* Advances the transaction's timers. */

void SIPNonInviteServer::clock(uint32_t ms)
{
    if (m_state == TransactionState::TERMINATED)
        return;

    m_timerJ.clock(ms);
    m_unanswered.clock(ms);

    if (m_state == TransactionState::COMPLETED) {
        if (m_timerJ.hasExpired())
            terminate(TransactionError::NONE);
        return;
    }

    if (m_unanswered.hasExpired())
        terminate(TransactionError::UNANSWERED);
}

// ---------------------------------------------------------------------------
//  SIPNonInviteServer Private Class Members
// ---------------------------------------------------------------------------

/* Sends the stored response. */

bool SIPNonInviteServer::send()
{
    if (m_sender(m_datagram))
        return true;

    // RFC 3261 17.2.4: a transport failure ends the transaction and is reported to the transaction user
    terminate(TransactionError::TRANSPORT);
    return false;
}

/* Terminates the transaction. */

void SIPNonInviteServer::terminate(TransactionError::E error)
{
    m_timerJ.stop();
    m_unanswered.stop();

    m_state = TransactionState::TERMINATED;
    m_error = error;
}
