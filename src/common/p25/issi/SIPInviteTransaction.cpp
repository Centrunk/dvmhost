// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/SIPInviteTransaction.h"
#include "common/p25/issi/SIPHeaderFields.h"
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

    /* Tests whether a status code is a success (2xx). */
    bool isSuccess(uint16_t status)
    {
        return status >= 200U && status <= 299U;
    }

    /* Tests whether a status code is a final failure (300-699). */
    bool isFailure(uint16_t status)
    {
        return status >= 300U && status <= 699U;
    }
} // namespace

// ---------------------------------------------------------------------------
//  SIPInviteClient Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPInviteClient class. */

SIPInviteClient::SIPInviteClient(const SIPTimers& timers, Sender sender) :
    m_state(TransactionState::CALLING),
    m_error(TransactionError::NONE),
    m_retransmissions(0U),
    m_timers(timers),
    m_sender(std::move(sender)),
    m_request(),
    m_datagram(),
    m_ack(),
    m_started(false),
    m_interval(timers.getT1()),
    m_timerA(TICKS_PER_SEC),
    m_timerB(TICKS_PER_SEC),
    m_timerD(TICKS_PER_SEC),
    m_timerM(TICKS_PER_SEC)
{
    /* stub */
}

/* Sends the INVITE and starts Timers A and B. */

bool SIPInviteClient::start(const SIPMessage& request)
{
    if (m_started || !m_sender || !request.isRequest() || request.getMethod() != ISSI_SIP_INVITE)
        return false;

    // responses are matched through the top Via branch and the CSeq method (RFC 3261 17.1.3)
    SIPTransactionKey key;
    if (!SIPTransactionKey::forClient(request, key) || key.getMethod() != ISSI_SIP_INVITE)
        return false;

    std::string datagram;
    if (!request.encode(datagram))
        return false;

    m_request = request;
    m_datagram = datagram;
    m_started = true;
    m_interval = m_timers.getT1();
    m_timerA.start(0U, m_interval);
    m_timerB.start(0U, m_timers.transactionTimeout());

    return send(m_datagram);
}

/* Processes a response matched to this transaction. */

bool SIPInviteClient::receive(const SIPMessage& response)
{
    if (!m_started || response.isRequest())
        return false;

    uint16_t status = response.getStatusCode();
    switch (m_state) {
    case TransactionState::CALLING:
    case TransactionState::PROCEEDING:
        if (isProvisional(status)) {
            // any response stops retransmission (RFC 3261 17.1.1.2, TIA-102.BACA-B 6.4.1.2), and Timer B only
            // guards the CALLING state
            m_timerA.stop();
            m_timerB.stop();
            m_state = TransactionState::PROCEEDING;
            return true;
        }

        if (isSuccess(status)) {
            // the transaction user acknowledges a 2xx itself, outside this transaction (RFC 3261 13.2.2.4)
            m_timerA.stop();
            m_timerB.stop();
            m_state = TransactionState::ACCEPTED;
            m_timerM.start(0U, m_timers.transactionTimeout());
            return true;
        }

        if (isFailure(status)) {
            std::string ack;
            if (!buildAck(response, ack))
                return false;

            m_timerA.stop();
            m_timerB.stop();
            m_ack = ack;
            m_state = TransactionState::COMPLETED;
            m_timerD.start(0U, m_timers.timerD());

            // a failed ACK send terminates the transaction, but the final response still reaches the user
            send(m_ack);
            return true;
        }

        return false;

    case TransactionState::COMPLETED:
        // a retransmitted final response means the ACK was lost (RFC 3261 17.1.1.2)
        if (isFailure(status))
            send(m_ack);
        return false;

    case TransactionState::ACCEPTED:
        // RFC 6026 7.2: every 2xx goes up, so the transaction user acknowledges each one again
        return isSuccess(status);

    default:
        return false;
    }
}

/* Advances the transaction's timers. */

void SIPInviteClient::clock(uint32_t ms)
{
    if (!m_started || m_state == TransactionState::TERMINATED)
        return;

    m_timerA.clock(ms);
    m_timerB.clock(ms);
    m_timerD.clock(ms);
    m_timerM.clock(ms);

    switch (m_state) {
    case TransactionState::CALLING:
        // Timer B is checked first: the INVITE is not retransmitted once the transaction has timed out
        if (m_timerB.hasExpired()) {
            terminate(TransactionError::TIMEOUT);
            break;
        }

        if (m_timerA.hasExpired()) {
            m_interval = m_timers.nextInterval(m_interval, false);
            m_timerA.start(0U, m_interval);

            m_retransmissions++;
            send(m_datagram);
        }
        break;

    case TransactionState::COMPLETED:
        if (m_timerD.hasExpired())
            terminate(TransactionError::NONE);
        break;

    case TransactionState::ACCEPTED:
        if (m_timerM.hasExpired())
            terminate(TransactionError::NONE);
        break;

    default:
        break;
    }
}

// ---------------------------------------------------------------------------
//  SIPInviteClient Private Class Members
// ---------------------------------------------------------------------------

/* Builds the encoded ACK for a non-2xx final response. */

bool SIPInviteClient::buildAck(const SIPMessage& response, std::string& ack) const
{
    // RFC 3261 17.1.1.3: the To comes from the response, so it carries the tag the peer chose
    const std::string* to = response.getHeader("To");
    if (to == nullptr)
        return false;

    // the INVITE was checked in start(), so its Via and CSeq are present and decodable
    SIPCSeq cseq;
    const std::string* inviteCSeq = m_request.getHeader("CSeq");
    if (inviteCSeq == nullptr || !cseq.decode(*inviteCSeq))
        return false;

    std::string ackCSeq;
    if (!SIPCSeq::make(cseq.getNumber(), ISSI_SIP_ACK).encode(ackCSeq))
        return false;

    // RFC 3261 17.1.1.3: the Request-URI, Call-ID, From and the single top Via of the INVITE, with its Route
    // set; Max-Forwards is required in every request (RFC 3261 8.1.1)
    SIPMessage message = SIPMessage::request(ISSI_SIP_ACK, m_request.getRequestUri());
    message.addHeader("Via", *m_request.getHeader("Via"));

    const std::string* maxForwards = m_request.getHeader("Max-Forwards");
    message.addHeader("Max-Forwards", (maxForwards != nullptr) ? *maxForwards : std::to_string(ISSI_SIP_MAX_FORWARDS));

    for (const std::string& route : m_request.getHeaders("Route"))
        message.addHeader("Route", route);

    const std::string* from = m_request.getHeader("From");
    if (from != nullptr)
        message.addHeader("From", *from);
    message.addHeader("To", *to);

    const std::string* callId = m_request.getHeader("Call-ID");
    if (callId != nullptr)
        message.addHeader("Call-ID", *callId);
    message.addHeader("CSeq", ackCSeq);

    return message.encode(ack);
}

/* Sends a datagram. */

bool SIPInviteClient::send(const std::string& datagram)
{
    if (m_sender(datagram))
        return true;

    // RFC 3261 17.1.4: a transport failure ends the transaction and is reported to the transaction user
    terminate(TransactionError::TRANSPORT);
    return false;
}

/* Terminates the transaction. */

void SIPInviteClient::terminate(TransactionError::E error)
{
    m_timerA.stop();
    m_timerB.stop();
    m_timerD.stop();
    m_timerM.stop();

    m_state = TransactionState::TERMINATED;
    m_error = error;
}

// ---------------------------------------------------------------------------
//  SIPInviteServer Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPInviteServer class. */

SIPInviteServer::SIPInviteServer(const SIPTimers& timers, Sender sender) :
    m_state(TransactionState::PROCEEDING),
    m_error(TransactionError::NONE),
    m_lastStatus(0U),
    m_retransmissions(0U),
    m_timers(timers),
    m_sender(std::move(sender)),
    m_datagram(),
    m_acknowledged(false),
    m_interval(timers.getT1()),
    m_timerG(TICKS_PER_SEC),
    m_timerH(TICKS_PER_SEC),
    m_timerI(TICKS_PER_SEC)
{
    /* stub */
}

/* Sends a response of the transaction user. */

bool SIPInviteServer::respond(const SIPMessage& response)
{
    // after the final response the transaction itself retransmits it, and the user sends no other
    if (m_state != TransactionState::PROCEEDING || !m_sender || response.isRequest())
        return false;

    uint16_t status = response.getStatusCode();
    if (!isProvisional(status) && !isSuccess(status) && !isFailure(status))
        return false;

    std::string datagram;
    if (!response.encode(datagram))
        return false;

    m_datagram = datagram;
    m_lastStatus = status;

    if (!isProvisional(status)) {
        // A 2xx is retransmitted as RFC 3261 13.3.1.4 has the UAS core do, the same T1 to T2 schedule as Timer G,
        // and Timer L (RFC 6026) waits as long as Timer H does.
        m_state = isSuccess(status) ? TransactionState::ACCEPTED : TransactionState::COMPLETED;
        m_interval = m_timers.getT1();
        m_timerG.start(0U, m_interval);
        m_timerH.start(0U, m_timers.transactionTimeout());
    }

    return send();
}

/* Processes a retransmission of the INVITE. */

void SIPInviteServer::receiveRetransmission()
{
    // RFC 3261 17.2.1 answers in PROCEEDING (once something was sent) and COMPLETED; RFC 6026 7.1 absorbs a
    // retransmitted INVITE in ACCEPTED, where the 2xx is already being retransmitted on its own timer
    if (m_state == TransactionState::COMPLETED || (m_state == TransactionState::PROCEEDING && !m_datagram.empty()))
        send();
}

/* Processes an ACK for the final response. */

bool SIPInviteServer::receiveAck()
{
    switch (m_state) {
    case TransactionState::COMPLETED:
        // RFC 3261 17.2.1: CONFIRMED absorbs further ACKs until Timer I
        m_timerG.stop();
        m_timerH.stop();
        m_acknowledged = true;
        m_state = TransactionState::CONFIRMED;
        m_timerI.start(0U, m_timers.getT4());
        return true;

    case TransactionState::ACCEPTED:
        if (m_acknowledged)
            return false;

        // the 2xx stops, and ACCEPTED stays until Timer L to absorb retransmitted INVITEs (RFC 6026 7.1)
        m_timerG.stop();
        m_acknowledged = true;
        return true;

    default:
        return false;
    }
}

/* Advances the transaction's timers. */

void SIPInviteServer::clock(uint32_t ms)
{
    if (m_state == TransactionState::TERMINATED)
        return;

    m_timerG.clock(ms);
    m_timerH.clock(ms);
    m_timerI.clock(ms);

    switch (m_state) {
    case TransactionState::COMPLETED:
    case TransactionState::ACCEPTED:
        // Timer H (Timer L after a 2xx) is checked first: nothing is retransmitted once it has expired
        if (m_timerH.hasExpired()) {
            terminate(m_acknowledged ? TransactionError::NONE : TransactionError::NO_ACK);
            break;
        }

        if (m_timerG.hasExpired()) {
            m_interval = m_timers.nextInterval(m_interval, true);
            m_timerG.start(0U, m_interval);

            m_retransmissions++;
            send();
        }
        break;

    case TransactionState::CONFIRMED:
        if (m_timerI.hasExpired())
            terminate(TransactionError::NONE);
        break;

    default:
        break;
    }
}

// ---------------------------------------------------------------------------
//  SIPInviteServer Private Class Members
// ---------------------------------------------------------------------------

/* Sends the stored response. */

bool SIPInviteServer::send()
{
    if (m_sender(m_datagram))
        return true;

    // RFC 3261 17.2.4: a transport failure ends the transaction and is reported to the transaction user
    terminate(TransactionError::TRANSPORT);
    return false;
}

/* Terminates the transaction. */

void SIPInviteServer::terminate(TransactionError::E error)
{
    m_timerG.stop();
    m_timerH.stop();
    m_timerI.stop();

    m_state = TransactionState::TERMINATED;
    m_error = error;
}
