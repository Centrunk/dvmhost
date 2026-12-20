// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/SIPTransactionLayer.h"
#include "common/p25/issi/SIPDialog.h"
#include "common/p25/issi/SIPHeaderFields.h"
#include "common/Log.h"

#include <cinttypes>
#include <cstdio>
#include <utility>
#include <vector>

using namespace network::udp;
using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

namespace
{
    /* Tests whether a datagram holds only line breaks, the RFC 5626 keepalive. */
    bool isKeepalive(const uint8_t* data, uint32_t length)
    {
        for (uint32_t i = 0U; i < length; i++) {
            if (data[i] != '\r' && data[i] != '\n')
                return false;
        }

        return true;
    }

    /* Tests whether a request's top Via decodes, so a response to it can be matched by its sender. */
    bool hasTopVia(const SIPMessage& request)
    {
        const std::string* value = request.getHeader("Via");
        SIPVia via;
        return value != nullptr && via.decode(*value);
    }
} // namespace

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPTransactionLayer class. */

SIPTransactionLayer::SIPTransactionLayer(const SIPTimers& timers, Transport transport, SIPTransactionUser* user) :
    m_timers(timers),
    m_transport(std::move(transport)),
    m_user(user),
    m_filter(),
    m_inviteClients(),
    m_clients(),
    m_inviteServers(),
    m_servers(),
    m_random()
{
    std::random_device rd;
    m_random.seed(((uint64_t)rd() << 32) | (uint64_t)rd());
}

/* Sets the filter applied to every received datagram. */

void SIPTransactionLayer::setSourceFilter(SourceFilter filter)
{
    m_filter = std::move(filter);
}

/* Processes one received datagram. */

void SIPTransactionLayer::receive(const uint8_t* data, uint32_t length, const sockaddr_storage& address,
    uint32_t addrLen)
{
    if (data == nullptr || length == 0U || m_user == nullptr)
        return;

    // the source is checked before anything is decoded or stored
    if (m_filter && !m_filter(address, addrLen))
        return;

    if (isKeepalive(data, length))
        return;

    // A datagram that does not decode cannot be answered, since a response needs its Via, CSeq and tags. The
    // reason is logged, never the content, which may carry authentication material.
    SIPMessage message;
    const char* reason = nullptr;
    if (!message.decode(data, length, &reason)) {
        LogDebug(LOG_NET, "ISSI SIP, undecodable datagram, from = %s:%u, reason = %s", Socket::address(address).c_str(),
            Socket::port(address), (reason != nullptr) ? reason : "unknown");
        return;
    }

    if (message.isRequest())
        receiveRequest(message, address, addrLen);
    else
        receiveResponse(message, address);
}

/* Advances every transaction, removes those that terminated and reports those that failed. */

void SIPTransactionLayer::clock(uint32_t ms)
{
    // failures are reported once the maps are settled, so the transaction user may call back into the layer
    std::vector<std::pair<SIPTransactionKey, std::pair<bool, TransactionError::E>>> failed;

    for (auto it = m_inviteClients.begin(); it != m_inviteClients.end();) {
        it->second->clock(ms);
        if (!it->second->isTerminated()) {
            ++it;
            continue;
        }

        if (it->second->getError() != TransactionError::NONE)
            failed.push_back({ it->first, { true, it->second->getError() } });
        it = m_inviteClients.erase(it);
    }

    for (auto it = m_clients.begin(); it != m_clients.end();) {
        it->second->clock(ms);
        if (!it->second->isTerminated()) {
            ++it;
            continue;
        }

        if (it->second->getError() != TransactionError::NONE)
            failed.push_back({ it->first, { true, it->second->getError() } });
        it = m_clients.erase(it);
    }

    for (auto it = m_inviteServers.begin(); it != m_inviteServers.end();) {
        it->second->clock(ms);
        if (!it->second->isTerminated()) {
            ++it;
            continue;
        }

        if (it->second->getError() != TransactionError::NONE)
            failed.push_back({ it->first, { false, it->second->getError() } });
        it = m_inviteServers.erase(it);
    }

    for (auto it = m_servers.begin(); it != m_servers.end();) {
        it->second->clock(ms);
        if (!it->second->isTerminated()) {
            ++it;
            continue;
        }

        if (it->second->getError() != TransactionError::NONE)
            failed.push_back({ it->first, { false, it->second->getError() } });
        it = m_servers.erase(it);
    }

    if (m_user == nullptr)
        return;

    for (const auto& entry : failed)
        m_user->transactionFailed(entry.first, entry.second.first, entry.second.second);
}

/* Sends a request in a new client transaction. */

bool SIPTransactionLayer::sendRequest(const SIPMessage& request, const sockaddr_storage& address, uint32_t addrLen,
    SIPTransactionKey& key, uint32_t timeout)
{
    // an ACK for a 2xx is sent outside any transaction, and an ACK for a failure by the INVITE transaction
    if (!request.isRequest() || request.getMethod() == ISSI_SIP_ACK)
        return false;

    SIPTransactionKey made;
    if (!SIPTransactionKey::forClient(request, made))
        return false;

    if (request.getMethod() == ISSI_SIP_INVITE) {
        if (m_inviteClients.find(made) != m_inviteClients.end())
            return false;

        std::unique_ptr<SIPInviteClient> transaction(new SIPInviteClient(m_timers, senderTo(address, addrLen)));
        if (!transaction->start(request))
            return false;

        m_inviteClients[made] = std::move(transaction);
    }
    else {
        if (m_clients.find(made) != m_clients.end())
            return false;

        std::unique_ptr<SIPNonInviteClient> transaction(new SIPNonInviteClient(m_timers, senderTo(address, addrLen),
            timeout));
        if (!transaction->start(request))
            return false;

        m_clients[made] = std::move(transaction);
    }

    key = made;
    return true;
}

/* Sends a request outside any transaction. */

bool SIPTransactionLayer::sendAck(const SIPMessage& request, const sockaddr_storage& address, uint32_t addrLen)
{
    if (!request.isRequest() || request.getMethod() != ISSI_SIP_ACK || !m_transport)
        return false;

    std::string datagram;
    if (!request.encode(datagram))
        return false;

    return m_transport(datagram, address, addrLen);
}

/* Sends a response in a server transaction. */

bool SIPTransactionLayer::respond(const SIPTransactionKey& key, const SIPMessage& response)
{
    if (key.getMethod() == ISSI_SIP_INVITE) {
        auto it = m_inviteServers.find(key);
        return (it != m_inviteServers.end()) && it->second->respond(response);
    }

    auto it = m_servers.find(key);
    return (it != m_servers.end()) && it->second->respond(response);
}

/* Passes the ACK for a 2xx to the INVITE server transaction that sent the 2xx. */

bool SIPTransactionLayer::acknowledge(const SIPTransactionKey& key)
{
    auto it = m_inviteServers.find(key);
    if (it == m_inviteServers.end() || it->second->getState() != TransactionState::ACCEPTED)
        return false;

    return it->second->receiveAck();
}

/* Makes a new Via branch. */

std::string SIPTransactionLayer::newBranch()
{
    char value[17];
    ::snprintf(value, sizeof(value), "%016" PRIx64, (uint64_t)m_random());
    return std::string(ISSI_SIP_BRANCH_COOKIE) + value;
}

/* Makes a new tag for a From or To. */

std::string SIPTransactionLayer::newTag()
{
    char value[17];
    ::snprintf(value, sizeof(value), "%016" PRIx64, (uint64_t)m_random());
    return std::string(value);
}

/* Makes a new Call-ID. */

std::string SIPTransactionLayer::newCallId()
{
    char value[33];
    ::snprintf(value, sizeof(value), "%016" PRIx64 "%016" PRIx64, (uint64_t)m_random(), (uint64_t)m_random());
    return std::string(value) + "@" + ISSI_DOMAIN_SUFFIX;
}

/* Makes a response to a request with the headers copied from it. */

SIPMessage SIPTransactionLayer::makeResponse(const SIPMessage& request, uint16_t status, const std::string& reason,
    const std::string& toTag)
{
    SIPMessage response = SIPMessage::response(status, reason);

    // every Via, in order (RFC 3261 8.2.6.2)
    for (const std::string& via : request.getHeaders("Via"))
        response.addHeader("Via", via);

    const std::string* from = request.getHeader("From");
    if (from != nullptr)
        response.addHeader("From", *from);

    const std::string* to = request.getHeader("To");
    if (to != nullptr) {
        std::string untagged;
        std::string tag;
        bool tagged = SIPDialog::splitTag(*to, untagged, tag);
        response.addHeader("To", (tagged || toTag.empty()) ? *to : (*to + ";tag=" + toTag));
    }

    const std::string* callId = request.getHeader("Call-ID");
    if (callId != nullptr)
        response.addHeader("Call-ID", *callId);

    const std::string* cseq = request.getHeader("CSeq");
    if (cseq != nullptr)
        response.addHeader("CSeq", *cseq);

    return response;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Processes a received response. */

void SIPTransactionLayer::receiveResponse(const SIPMessage& response, const sockaddr_storage& address)
{
    SIPTransactionKey key;
    if (!SIPTransactionKey::forClient(response, key))
        return;

    bool found = false;
    bool deliver = false;
    if (key.getMethod() == ISSI_SIP_INVITE) {
        auto it = m_inviteClients.find(key);
        found = it != m_inviteClients.end();
        if (found)
            deliver = it->second->receive(response);
    }
    else {
        auto it = m_clients.find(key);
        found = it != m_clients.end();
        if (found)
            deliver = it->second->receive(response);
    }

    // a response with no transaction is discarded (RFC 3261 17.1.3; RFC 6026 removes the 2xx exception)
    if (!found) {
        LogDebug(LOG_NET, "ISSI SIP, stray response, from = %s:%u, status = %u, method = %s",
            Socket::address(address).c_str(), Socket::port(address), response.getStatusCode(),
            key.getMethod().c_str());
        return;
    }

    if (deliver)
        m_user->responseReceived(response, key);
}

/* Processes a received request. */

void SIPTransactionLayer::receiveRequest(const SIPMessage& request, const sockaddr_storage& address, uint32_t addrLen)
{
    const bool isAck = request.getMethod() == ISSI_SIP_ACK;

    // RFC 3261 8.2: a request missing what every request carries gets 400, when it can be answered at all;
    // an ACK is never answered
    SIPTransactionKey key;
    bool keyed = SIPTransactionKey::forServer(request, key);
    if (!isWellFormed(request) || (!keyed && !isAck)) {
        if (!isAck && hasTopVia(request) && m_transport) {
            std::string datagram;
            if (makeResponse(request, 400U, "Bad Request").encode(datagram))
                m_transport(datagram, address, addrLen);
        }
        return;
    }

    if (isAck) {
        // An ACK for a non-2xx final response belongs to the INVITE transaction (RFC 3261 17.2.3). One that
        // matches a transaction that sent a 2xx reused the INVITE's branch; it still confirms the dialog.
        auto it = keyed ? m_inviteServers.find(key) : m_inviteServers.end();
        if (it != m_inviteServers.end()) {
            bool accepted = it->second->getState() == TransactionState::ACCEPTED;
            it->second->receiveAck();
            if (!accepted)
                return;
        }

        // an ACK for a 2xx is a new transaction of its own (RFC 3261 17.1.1.3), matched by its dialog
        m_user->requestReceived(request, address, addrLen, SIPTransactionKey());
        return;
    }

    // a retransmitted request is absorbed or answered by its transaction (RFC 3261 17.2.3)
    if (key.getMethod() == ISSI_SIP_INVITE) {
        auto it = m_inviteServers.find(key);
        if (it != m_inviteServers.end()) {
            it->second->receiveRetransmission();
            return;
        }
    }
    else {
        auto it = m_servers.find(key);
        if (it != m_servers.end()) {
            it->second->receiveRetransmission();
            return;
        }
    }

    if (!hasServerRoom(address))
        return;

    if (key.getMethod() == ISSI_SIP_CANCEL) {
        receiveCancel(request, address, addrLen, key);
        return;
    }

    if (key.getMethod() == ISSI_SIP_INVITE)
        m_inviteServers[key].reset(new SIPInviteServer(m_timers, senderTo(address, addrLen)));
    else
        m_servers[key].reset(new SIPNonInviteServer(m_timers, senderTo(address, addrLen)));

    m_user->requestReceived(request, address, addrLen, key);
}

/* Processes a received CANCEL that starts a new transaction. */

void SIPTransactionLayer::receiveCancel(const SIPMessage& request, const sockaddr_storage& address, uint32_t addrLen,
    const SIPTransactionKey& key)
{
    std::unique_ptr<SIPNonInviteServer> transaction(new SIPNonInviteServer(m_timers, senderTo(address, addrLen)));
    SIPNonInviteServer* cancel = transaction.get();
    m_servers[key] = std::move(transaction);

    SIPTransactionKey target;
    SIPTransactionKey::forCancelTarget(request, target);

    // RFC 3261 9.2: 481 when there is nothing to cancel; otherwise 200, even if the INVITE was already answered
    auto it = m_inviteServers.find(target);
    if (it == m_inviteServers.end()) {
        cancel->respond(makeResponse(request, 481U, "Call/Transaction Does Not Exist"));
        return;
    }

    cancel->respond(makeResponse(request, 200U, "OK"));

    // only an INVITE still without a final response is left for the transaction user to answer with 487
    if (it->second->getState() == TransactionState::PROCEEDING)
        m_user->requestReceived(request, address, addrLen, target);
}

/* Makes a sender bound to one address, for a transaction. */

std::function<bool(const std::string&)> SIPTransactionLayer::senderTo(const sockaddr_storage& address, uint32_t addrLen)
{
    Transport transport = m_transport;
    return [transport, address, addrLen](const std::string& datagram) {
        return transport && transport(datagram, address, addrLen);
    };
}

/* Tests whether a server transaction may be added. */

bool SIPTransactionLayer::hasServerRoom(const sockaddr_storage& address) const
{
    if (serverCount() < ISSI_SIP_MAX_SERVER_TRANSACTIONS)
        return true;

    LogWarning(LOG_NET, "ISSI SIP, server transaction limit reached, request dropped, from = %s:%u",
        Socket::address(address).c_str(), Socket::port(address));
    return false;
}

/* Tests whether a request carries the headers every request has. */

bool SIPTransactionLayer::isWellFormed(const SIPMessage& request)
{
    if (!hasTopVia(request) || request.getHeader("From") == nullptr || request.getHeader("To") == nullptr)
        return false;

    const std::string* callId = request.getHeader("Call-ID");
    if (callId == nullptr || callId->empty())
        return false;

    // the CSeq method is the request's own (RFC 3261 8.1.1.5)
    const std::string* value = request.getHeader("CSeq");
    SIPCSeq cseq;
    return value != nullptr && cseq.decode(*value) && cseq.getMethod() == request.getMethod();
}
