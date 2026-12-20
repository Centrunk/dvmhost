// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/network/udp/Socket.h"
#include "common/p25/issi/ISSIDefines.h"
#include "common/p25/issi/SIPHeaderFields.h"
#include "common/p25/issi/SIPMessage.h"
#include "common/p25/issi/SIPTransactionLayer.h"

#include <catch2/catch_test_macros.hpp>

#include <cstring>
#include <set>
#include <string>
#include <vector>

using namespace network::udp;
using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// Behaviour follows RFC 3261 8.2, 9.2 and 17 with RFC 6026; responses go to the datagram source because an ISSI
// Via names an RFSS and carries no address (TIA-102.BACA-B 3.5.17). Addresses are from TEST-NET-1 (RFC 5737).

namespace
{
    const char VIA[] = "SIP/2.0/UDP 02.001.00001.p25dr;branch=z9hG4bK7a83e5750418bce23d5106b4c06cc632.2";
    const char FROM[] = "<sip:00001001000001@p25dr;user=TIA-P25-SU>;tag=1a2b";
    const char TO[] = "<sip:00001001000002@p25dr;user=TIA-P25-SU>";
    const char CALL_ID[] = "8a3c01f2.00000001@p25dr";
    const uint32_t STEP_MS = 100U;

    /* One datagram handed to the transport. */
    struct Sent {
        std::string datagram;
        std::string address;
        uint16_t port;
    };

    /* One event the layer reported to its transaction user. */
    struct Event {
        std::string kind;
        std::string method;
        uint16_t status;
        SIPTransactionKey key;
        bool client;
        TransactionError::E error;
    };

    /* Records the layer's output and its calls to the transaction user. */
    class Harness : public SIPTransactionUser {
    public:
        bool fail = false;
        std::vector<Sent> sent;
        std::vector<Event> events;
        SIPTransactionLayer layer;
        // when set, each new non-INVITE request is answered with this status from inside the callback
        uint16_t autoRespond = 0U;

        Harness() :
            layer(SIPTimers(), [this](const std::string& datagram, const sockaddr_storage& address, uint32_t) {
                if (fail)
                    return false;
                sent.push_back(Sent { datagram, Socket::address(address), Socket::port(address) });
                return true;
            }, this)
        {
            /* stub */
        }

        void requestReceived(const SIPMessage& request, const sockaddr_storage&, uint32_t,
            const SIPTransactionKey& key) override
        {
            events.push_back(Event { "request", request.getMethod(), 0U, key, false, TransactionError::NONE });
            if (autoRespond != 0U && request.getMethod() != ISSI_SIP_ACK)
                layer.respond(key, SIPTransactionLayer::makeResponse(request, autoRespond, "Auto", "77"));
        }

        void responseReceived(const SIPMessage& response, const SIPTransactionKey& key) override
        {
            events.push_back(Event { "response", std::string(), response.getStatusCode(), key, true,
                TransactionError::NONE });
        }

        void transactionFailed(const SIPTransactionKey& key, bool client, TransactionError::E error) override
        {
            events.push_back(Event { "failed", key.getMethod(), 0U, key, client, error });
        }

        /* Feeds one datagram to the layer from an address. */
        void feed(const std::string& text, const sockaddr_storage& address, uint32_t addrLen)
        {
            layer.receive((const uint8_t*)text.data(), (uint32_t)text.length(), address, addrLen);
        }

        /* Clocks the layer in STEP_MS steps for a duration. */
        void run(uint32_t ms)
        {
            for (uint32_t elapsed = 0U; elapsed < ms; elapsed += STEP_MS)
                layer.clock(STEP_MS);
        }
    };

    /* Makes an IPv4 address. */
    void makeAddress(const char* ip, uint16_t port, sockaddr_storage& address, uint32_t& addrLen)
    {
        ::memset(&address, 0, sizeof(address));
        REQUIRE(Socket::lookup(ip, port, address, addrLen) == 0);
    }

    /* Builds a request datagram. */
    std::string request(const std::string& method, const std::string& via = VIA, const std::string& cseq = "",
        bool withCallId = true)
    {
        std::string text = method + " sip:01.001.00001.p25dr SIP/2.0\r\n";
        if (!via.empty())
            text += "Via: " + via + "\r\n";
        text += "Max-Forwards: 70\r\n";
        text += std::string("From: ") + FROM + "\r\n";
        text += std::string("To: ") + TO + "\r\n";
        if (withCallId)
            text += std::string("Call-ID: ") + CALL_ID + "\r\n";
        text += "CSeq: " + (cseq.empty() ? ("1 " + method) : cseq) + "\r\n";
        text += "Content-Length: 0\r\n\r\n";
        return text;
    }

    /* Builds a response datagram to a request we sent. */
    std::string response(uint16_t status, const std::string& reason, const std::string& via,
        const std::string& cseq)
    {
        return "SIP/2.0 " + std::to_string(status) + " " + reason + "\r\n"
            "Via: " + via + "\r\n"
            "From: " + std::string(FROM) + "\r\n"
            "To: " + std::string(TO) + ";tag=9f8e\r\n"
            "Call-ID: " + std::string(CALL_ID) + "\r\n"
            "CSeq: " + cseq + "\r\n"
            "Content-Length: 0\r\n\r\n";
    }

    /* Decodes a datagram the layer sent. */
    SIPMessage decodeSent(const Sent& sent)
    {
        SIPMessage message;
        REQUIRE(message.decode((const uint8_t*)sent.datagram.data(), (uint32_t)sent.datagram.length()));
        return message;
    }

    /* Builds a request message to send, with a branch from the layer. */
    SIPMessage outgoing(SIPTransactionLayer& layer, const std::string& method, std::string& via)
    {
        via = std::string("SIP/2.0/UDP 01.001.00001.p25dr;branch=") + layer.newBranch();
        SIPMessage message = SIPMessage::request(method, "sip:02.001.00001.p25dr");
        message.addHeader("Via", via);
        message.addHeader("Max-Forwards", "70");
        message.addHeader("From", FROM);
        message.addHeader("To", TO);
        message.addHeader("Call-ID", CALL_ID);
        message.addHeader("CSeq", "1 " + method);
        return message;
    }
} // namespace

TEST_CASE("ISSI SIP transaction layer runs server transactions", "[p25][issi][sip]")
{
    sockaddr_storage peer;
    uint32_t peerLen = 0U;
    makeAddress("192.0.2.20", 5060U, peer, peerLen);

    SECTION("a new request is delivered once and answered at the source address") {
        Harness h;
        h.feed(request("REGISTER"), peer, peerLen);
        REQUIRE(h.events.size() == 1U);
        REQUIRE(h.events[0U].kind == "request");
        REQUIRE(h.events[0U].method == "REGISTER");
        const SIPTransactionKey key = h.events[0U].key;
        REQUIRE(key.getSentBy() == "02.001.00001.p25dr");
        REQUIRE(h.layer.serverCount() == 1U);

        // a retransmission before any response is absorbed
        h.feed(request("REGISTER"), peer, peerLen);
        REQUIRE(h.events.size() == 1U);
        REQUIRE(h.sent.empty());

        SIPMessage request200;
        const std::string text = request("REGISTER");
        REQUIRE(request200.decode((const uint8_t*)text.data(), (uint32_t)text.length()));
        REQUIRE(h.layer.respond(key, SIPTransactionLayer::makeResponse(request200, 200U, "OK", "5c")));

        // the Via names an RFSS, so the response goes to where the request came from
        REQUIRE(h.sent.size() == 1U);
        REQUIRE(h.sent[0U].address == "192.0.2.20");
        REQUIRE(h.sent[0U].port == 5060U);
        SIPMessage sent = decodeSent(h.sent[0U]);
        REQUIRE(sent.getStatusCode() == 200U);
        REQUIRE(*sent.getHeader("To") == std::string(TO) + ";tag=5c");

        // a retransmission is answered with the same response, and not delivered
        h.feed(request("REGISTER"), peer, peerLen);
        REQUIRE(h.sent.size() == 2U);
        REQUIRE(h.sent[1U].datagram == h.sent[0U].datagram);
        REQUIRE(h.events.size() == 1U);

        // Timer J removes it without a failure
        h.run(32000U);
        REQUIRE(h.layer.serverCount() == 0U);
        REQUIRE(h.events.size() == 1U);
        REQUIRE_FALSE(h.layer.respond(key, SIPTransactionLayer::makeResponse(request200, 200U, "OK")));
    }

    SECTION("the transaction user may answer from inside the callback") {
        Harness h;
        h.autoRespond = 405U;
        h.feed(request("MESSAGE"), peer, peerLen);
        REQUIRE(h.sent.size() == 1U);
        REQUIRE(decodeSent(h.sent[0U]).getStatusCode() == 405U);
    }

    SECTION("the same branch from another RFSS is another request") {
        Harness h;
        h.feed(request("REGISTER"), peer, peerLen);
        h.feed(request("REGISTER", "SIP/2.0/UDP 03.001.00001.p25dr;branch=z9hG4bK7a83e5750418bce23d5106b4c06cc632.2"),
            peer, peerLen);
        REQUIRE(h.events.size() == 2U);
        REQUIRE(h.events[0U].key != h.events[1U].key);
    }

    SECTION("an unanswered request and a failed send are reported") {
        Harness h;
        h.feed(request("OPTIONS"), peer, peerLen);
        h.run(32000U);
        REQUIRE(h.events.size() == 2U);
        REQUIRE(h.events[1U].kind == "failed");
        REQUIRE_FALSE(h.events[1U].client);
        REQUIRE(h.events[1U].error == TransactionError::UNANSWERED);
        REQUIRE(h.layer.serverCount() == 0U);

        Harness f;
        f.feed(request("OPTIONS"), peer, peerLen);
        f.fail = true;
        SIPMessage options;
        const std::string text = request("OPTIONS");
        REQUIRE(options.decode((const uint8_t*)text.data(), (uint32_t)text.length()));
        REQUIRE_FALSE(f.layer.respond(f.events[0U].key, SIPTransactionLayer::makeResponse(options, 200U, "OK")));
        f.run(STEP_MS);
        REQUIRE(f.events.size() == 2U);
        REQUIRE(f.events[1U].error == TransactionError::TRANSPORT);
    }

    SECTION("an INVITE answered with a 2xx stops retransmitting once its dialog passes the ACK on") {
        Harness h;
        h.feed(request("INVITE"), peer, peerLen);
        REQUIRE(h.events.size() == 1U);
        const SIPTransactionKey invite = h.events[0U].key;
        REQUIRE(invite.getMethod() == "INVITE");

        SIPMessage inviteMessage;
        const std::string text = request("INVITE");
        REQUIRE(inviteMessage.decode((const uint8_t*)text.data(), (uint32_t)text.length()));
        REQUIRE(h.layer.respond(invite, SIPTransactionLayer::makeResponse(inviteMessage, 200U, "OK", "5c")));
        h.run(600U);
        REQUIRE(h.sent.size() == 2U);

        // a retransmitted INVITE is absorbed (RFC 6026 7.1)
        h.feed(request("INVITE"), peer, peerLen);
        REQUIRE(h.sent.size() == 2U);
        REQUIRE(h.events.size() == 1U);

        // the ACK for a 2xx has its own branch, and reaches the user with no transaction
        h.feed(request("ACK", "SIP/2.0/UDP 02.001.00001.p25dr;branch=z9hG4bKack1"), peer, peerLen);
        REQUIRE(h.events.size() == 2U);
        REQUIRE(h.events[1U].method == "ACK");
        REQUIRE(h.events[1U].key == SIPTransactionKey());

        REQUIRE(h.layer.acknowledge(invite));
        REQUIRE_FALSE(h.layer.acknowledge(invite));

        // Timer L, 32 seconds from the 2xx, ends it without a failure
        h.run(31400U);
        REQUIRE(h.sent.size() == 2U);
        REQUIRE(h.layer.serverCount() == 0U);
        REQUIRE(h.events.size() == 2U);
    }

    SECTION("a bare-cookie ACK for a 2xx also reaches the user") {
        Harness h;
        h.feed(request("ACK", "SIP/2.0/UDP 02.001.00001.p25dr;branch=z9hG4bK"), peer, peerLen);
        REQUIRE(h.events.size() == 1U);
        REQUIRE(h.events[0U].method == "ACK");
        REQUIRE(h.sent.empty());
    }

    SECTION("an ACK that reuses the INVITE's branch after a 2xx stops it and reaches the user") {
        Harness h;
        h.feed(request("INVITE"), peer, peerLen);
        const SIPTransactionKey invite = h.events[0U].key;
        SIPMessage inviteMessage;
        const std::string text = request("INVITE");
        REQUIRE(inviteMessage.decode((const uint8_t*)text.data(), (uint32_t)text.length()));
        REQUIRE(h.layer.respond(invite, SIPTransactionLayer::makeResponse(inviteMessage, 200U, "OK", "5c")));

        h.feed(request("ACK"), peer, peerLen);
        REQUIRE(h.events.size() == 2U);
        REQUIRE(h.events[1U].method == "ACK");
        REQUIRE_FALSE(h.layer.acknowledge(invite));
        h.run(32000U);
        REQUIRE(h.sent.size() == 1U);
    }

    SECTION("an ACK for a non-2xx final response stays inside the INVITE transaction") {
        Harness h;
        h.feed(request("INVITE"), peer, peerLen);
        const SIPTransactionKey invite = h.events[0U].key;
        SIPMessage inviteMessage;
        const std::string text = request("INVITE");
        REQUIRE(inviteMessage.decode((const uint8_t*)text.data(), (uint32_t)text.length()));
        REQUIRE(h.layer.respond(invite, SIPTransactionLayer::makeResponse(inviteMessage, 486U, "Busy Here", "5c")));

        h.feed(request("ACK"), peer, peerLen);
        REQUIRE(h.events.size() == 1U);
        REQUIRE_FALSE(h.layer.acknowledge(invite));

        h.run(10000U);
        REQUIRE(h.sent.size() == 1U);
        REQUIRE(h.layer.serverCount() == 0U);
        REQUIRE(h.events.size() == 1U);
    }

    SECTION("a 2xx that is never acknowledged is reported for the user to send BYE") {
        Harness h;
        h.feed(request("INVITE"), peer, peerLen);
        const SIPTransactionKey invite = h.events[0U].key;
        SIPMessage inviteMessage;
        const std::string text = request("INVITE");
        REQUIRE(inviteMessage.decode((const uint8_t*)text.data(), (uint32_t)text.length()));
        REQUIRE(h.layer.respond(invite, SIPTransactionLayer::makeResponse(inviteMessage, 200U, "OK", "5c")));

        h.run(32000U);
        REQUIRE(h.events.size() == 2U);
        REQUIRE(h.events[1U].kind == "failed");
        REQUIRE(h.events[1U].key == invite);
        REQUIRE(h.events[1U].error == TransactionError::NO_ACK);
    }

    SECTION("a CANCEL is answered by the layer and passed on only while the INVITE is unanswered") {
        Harness h;
        h.feed(request("INVITE"), peer, peerLen);
        const SIPTransactionKey invite = h.events[0U].key;

        h.feed(request("CANCEL"), peer, peerLen);
        REQUIRE(h.sent.size() == 1U);
        SIPMessage ok = decodeSent(h.sent[0U]);
        REQUIRE(ok.getStatusCode() == 200U);
        REQUIRE(*ok.getHeader("CSeq") == "1 CANCEL");

        // the user hears of it with the INVITE's key, to answer the INVITE with 487
        REQUIRE(h.events.size() == 2U);
        REQUIRE(h.events[1U].method == "CANCEL");
        REQUIRE(h.events[1U].key == invite);

        // a retransmitted CANCEL is answered by its own transaction
        h.feed(request("CANCEL"), peer, peerLen);
        REQUIRE(h.sent.size() == 2U);
        REQUIRE(h.sent[1U].datagram == h.sent[0U].datagram);
        REQUIRE(h.events.size() == 2U);
    }

    SECTION("a CANCEL with nothing to cancel gets 481, and one after the final response gets 200 alone") {
        Harness h;
        h.feed(request("CANCEL"), peer, peerLen);
        REQUIRE(h.sent.size() == 1U);
        REQUIRE(decodeSent(h.sent[0U]).getStatusCode() == 481U);
        REQUIRE(h.events.empty());

        Harness a;
        a.feed(request("INVITE"), peer, peerLen);
        SIPMessage inviteMessage;
        const std::string text = request("INVITE");
        REQUIRE(inviteMessage.decode((const uint8_t*)text.data(), (uint32_t)text.length()));
        REQUIRE(a.layer.respond(a.events[0U].key, SIPTransactionLayer::makeResponse(inviteMessage, 200U, "OK", "5c")));
        a.feed(request("CANCEL"), peer, peerLen);
        REQUIRE(a.sent.size() == 2U);
        REQUIRE(decodeSent(a.sent[1U]).getStatusCode() == 200U);
        REQUIRE(a.events.size() == 1U);
    }

    SECTION("a request missing what every request carries gets 400 when it can be answered") {
        Harness h;
        h.feed(request("REGISTER", VIA, "", false), peer, peerLen);
        h.feed(request("REGISTER", VIA, "1 OPTIONS"), peer, peerLen);
        h.feed(request("REGISTER", "SIP/2.0/UDP 02.001.00001.p25dr;branch=z9hG4bK"), peer, peerLen);
        REQUIRE(h.events.empty());
        REQUIRE(h.sent.size() == 3U);
        for (const Sent& sent : h.sent) {
            REQUIRE(decodeSent(sent).getStatusCode() == 400U);
            REQUIRE(sent.address == "192.0.2.20");
        }
        REQUIRE(h.layer.serverCount() == 0U);

        // no Via to answer with, an ACK, or no SIP at all: nothing is sent
        h.feed(request("REGISTER", ""), peer, peerLen);
        h.feed(request("REGISTER", "SIP/2.0/UDP 192.0.2.20;branch=z9hG4bK1"), peer, peerLen);
        h.feed(request("ACK", VIA, "", false), peer, peerLen);
        h.feed("not a SIP message\r\n\r\n", peer, peerLen);
        h.feed("\r\n\r\n", peer, peerLen);
        REQUIRE(h.sent.size() == 3U);
        REQUIRE(h.events.empty());
    }

    SECTION("a filtered source is not heard") {
        sockaddr_storage other;
        uint32_t otherLen = 0U;
        makeAddress("192.0.2.99", 5060U, other, otherLen);

        Harness h;
        h.layer.setSourceFilter([](const sockaddr_storage& address, uint32_t) {
            return Socket::address(address) == "192.0.2.20";
        });
        h.feed(request("REGISTER", VIA, "", false), other, otherLen);
        h.feed(request("REGISTER"), other, otherLen);
        REQUIRE(h.events.empty());
        REQUIRE(h.sent.empty());

        h.feed(request("REGISTER"), peer, peerLen);
        REQUIRE(h.events.size() == 1U);
    }

    SECTION("server transactions are bounded") {
        Harness h;
        for (uint32_t i = 0U; i < ISSI_SIP_MAX_SERVER_TRANSACTIONS + 1U; i++) {
            const std::string via = "SIP/2.0/UDP 02.001.00001.p25dr;branch=z9hG4bKb" + std::to_string(i);
            h.feed(request("OPTIONS", via), peer, peerLen);
        }

        REQUIRE(h.layer.serverCount() == ISSI_SIP_MAX_SERVER_TRANSACTIONS);
        REQUIRE(h.events.size() == ISSI_SIP_MAX_SERVER_TRANSACTIONS);

        // room comes back as transactions end
        h.run(32000U);
        REQUIRE(h.layer.serverCount() == 0U);
        h.feed(request("OPTIONS"), peer, peerLen);
        REQUIRE(h.layer.serverCount() == 1U);
    }
}

TEST_CASE("ISSI SIP transaction layer runs client transactions", "[p25][issi][sip]")
{
    sockaddr_storage peer;
    uint32_t peerLen = 0U;
    makeAddress("192.0.2.30", 5060U, peer, peerLen);

    SECTION("a request is sent, its response delivered once, and the transaction removed") {
        Harness h;
        std::string via;
        SIPTransactionKey key;
        REQUIRE(h.layer.sendRequest(outgoing(h.layer, "REGISTER", via), peer, peerLen, key));
        REQUIRE(key.getMethod() == "REGISTER");
        REQUIRE(h.sent.size() == 1U);
        REQUIRE(h.sent[0U].address == "192.0.2.30");
        REQUIRE(h.layer.clientCount() == 1U);

        h.feed(response(200U, "OK", via, "1 REGISTER"), peer, peerLen);
        REQUIRE(h.events.size() == 1U);
        REQUIRE(h.events[0U].kind == "response");
        REQUIRE(h.events[0U].status == 200U);
        REQUIRE(h.events[0U].key == key);

        h.feed(response(200U, "OK", via, "1 REGISTER"), peer, peerLen);
        REQUIRE(h.events.size() == 1U);

        h.run(5000U);
        REQUIRE(h.layer.clientCount() == 0U);
        REQUIRE(h.events.size() == 1U);
    }

    SECTION("a request with no answer is reported as timed out") {
        Harness h;
        std::string via;
        SIPTransactionKey key;
        REQUIRE(h.layer.sendRequest(outgoing(h.layer, "OPTIONS", via), peer, peerLen, key, SIPTimers().getT1()));
        h.run(500U);
        REQUIRE(h.events.size() == 1U);
        REQUIRE(h.events[0U].kind == "failed");
        REQUIRE(h.events[0U].client);
        REQUIRE(h.events[0U].error == TransactionError::TIMEOUT);
        REQUIRE(h.events[0U].key == key);
        REQUIRE(h.layer.clientCount() == 0U);
    }

    SECTION("an INVITE and its CANCEL are separate transactions on one branch") {
        Harness h;
        std::string via;
        SIPMessage invite = outgoing(h.layer, "INVITE", via);
        SIPTransactionKey inviteKey;
        REQUIRE(h.layer.sendRequest(invite, peer, peerLen, inviteKey));

        SIPMessage cancel = SIPMessage::request("CANCEL", invite.getRequestUri());
        cancel.addHeader("Via", via);
        cancel.addHeader("Max-Forwards", "70");
        cancel.addHeader("From", FROM);
        cancel.addHeader("To", TO);
        cancel.addHeader("Call-ID", CALL_ID);
        cancel.addHeader("CSeq", "1 CANCEL");
        SIPTransactionKey cancelKey;
        REQUIRE(h.layer.sendRequest(cancel, peer, peerLen, cancelKey));
        REQUIRE(cancelKey != inviteKey);
        REQUIRE(h.layer.clientCount() == 2U);

        h.feed(response(200U, "OK", via, "1 CANCEL"), peer, peerLen);
        h.feed(response(487U, "Request Terminated", via, "1 INVITE"), peer, peerLen);
        REQUIRE(h.events.size() == 2U);
        REQUIRE(h.events[0U].key == cancelKey);
        REQUIRE(h.events[1U].key == inviteKey);
        REQUIRE(h.events[1U].status == 487U);

        // the INVITE transaction acknowledged the 487 itself
        REQUIRE(decodeSent(h.sent.back()).getMethod() == "ACK");
    }

    SECTION("each retransmitted 2xx to an INVITE goes up, and the ACK is sent outside a transaction") {
        Harness h;
        std::string via;
        SIPTransactionKey key;
        REQUIRE(h.layer.sendRequest(outgoing(h.layer, "INVITE", via), peer, peerLen, key));
        h.feed(response(200U, "OK", via, "1 INVITE"), peer, peerLen);
        h.feed(response(200U, "OK", via, "1 INVITE"), peer, peerLen);
        REQUIRE(h.events.size() == 2U);

        std::string ackVia;
        SIPMessage ack = outgoing(h.layer, "ACK", ackVia);
        const size_t before = h.sent.size();
        REQUIRE(h.layer.sendAck(ack, peer, peerLen));
        REQUIRE(h.sent.size() == before + 1U);
        REQUIRE(decodeSent(h.sent.back()).getMethod() == "ACK");
        REQUIRE(h.layer.clientCount() == 1U);

        REQUIRE_FALSE(h.layer.sendAck(outgoing(h.layer, "BYE", ackVia), peer, peerLen));
    }

    SECTION("responses that match no transaction are discarded") {
        Harness h;
        h.feed(response(200U, "OK", VIA, "1 REGISTER"), peer, peerLen);
        h.feed(response(200U, "OK", VIA, "1 INVITE"), peer, peerLen);
        REQUIRE(h.events.empty());
        REQUIRE(h.sent.empty());
    }

    SECTION("requests that cannot start a client transaction are refused") {
        Harness h;
        std::string via;
        SIPTransactionKey key;
        REQUIRE_FALSE(h.layer.sendRequest(outgoing(h.layer, "ACK", via), peer, peerLen, key));

        SIPMessage request = outgoing(h.layer, "REGISTER", via);
        REQUIRE(h.layer.sendRequest(request, peer, peerLen, key));
        SIPTransactionKey again;
        REQUIRE_FALSE(h.layer.sendRequest(request, peer, peerLen, again));

        SIPMessage bare = SIPMessage::request("OPTIONS", "sip:02.001.00001.p25dr");
        bare.addHeader("Via", "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK");
        bare.addHeader("CSeq", "1 OPTIONS");
        REQUIRE_FALSE(h.layer.sendRequest(bare, peer, peerLen, again));

        h.fail = true;
        REQUIRE_FALSE(h.layer.sendRequest(outgoing(h.layer, "OPTIONS", via), peer, peerLen, again));
        REQUIRE(h.layer.clientCount() == 1U);
    }
}

TEST_CASE("ISSI SIP transaction layer helpers", "[p25][issi][sip]")
{
    SECTION("branches carry the magic cookie and 64 random bits") {
        Harness h;
        std::set<std::string> seen;
        for (uint32_t i = 0U; i < 256U; i++) {
            const std::string branch = h.layer.newBranch();
            REQUIRE(branch.length() == 7U + 16U);
            REQUIRE(branch.compare(0U, 7U, "z9hG4bK") == 0);
            REQUIRE(branch.find_first_not_of("0123456789abcdef", 7U) == std::string::npos);
            seen.insert(branch);
        }
        REQUIRE(seen.size() == 256U);
    }

    SECTION("a response copies Via, From, To, Call-ID and CSeq, tagging an untagged To") {
        SIPMessage request = SIPMessage::request("REGISTER", "sip:01.001.00001.p25dr");
        request.addHeader("Via", VIA);
        request.addHeader("Via", "SIP/2.0/UDP 03.001.00001.p25dr;branch=z9hG4bK2");
        request.addHeader("From", FROM);
        request.addHeader("To", TO);
        request.addHeader("Call-ID", CALL_ID);
        request.addHeader("CSeq", "4 REGISTER");
        request.addHeader("Contact", "<sip:00001001000002@02.001.00001.p25dr;user=TIA-P25-SU>");

        SIPMessage response = SIPTransactionLayer::makeResponse(request, 200U, "OK", "5c");
        std::string text;
        REQUIRE(response.encode(text));
        const std::string expected =
            "SIP/2.0 200 OK\r\n"
            "Via: SIP/2.0/UDP 02.001.00001.p25dr;branch=z9hG4bK7a83e5750418bce23d5106b4c06cc632.2\r\n"
            "Via: SIP/2.0/UDP 03.001.00001.p25dr;branch=z9hG4bK2\r\n"
            "From: <sip:00001001000001@p25dr;user=TIA-P25-SU>;tag=1a2b\r\n"
            "To: <sip:00001001000002@p25dr;user=TIA-P25-SU>;tag=5c\r\n"
            "Call-ID: 8a3c01f2.00000001@p25dr\r\n"
            "CSeq: 4 REGISTER\r\n"
            "Content-Length: 0\r\n"
            "\r\n";
        REQUIRE(text == expected);

        // a To that already has a tag keeps it, and no tag adds none
        SIPMessage tagged = SIPMessage::request("BYE", "sip:01.001.00001.p25dr");
        tagged.addHeader("To", std::string(TO) + ";tag=aa");
        REQUIRE(*SIPTransactionLayer::makeResponse(tagged, 200U, "OK", "5c").getHeader("To") ==
            std::string(TO) + ";tag=aa");
        REQUIRE(*SIPTransactionLayer::makeResponse(request, 100U, "Trying").getHeader("To") == TO);

        // the tag is found whatever the URI, and its name in any case, so a To is never tagged twice
        const char* const tags[] = { "<sip:someone@example.invalid>;tag=aa", "<sip:a@p25dr;tag=x>;TAG=bb",
            "sip:a@p25dr;user=TIA-P25-SU ; tag = cc" };
        for (const char* to : tags) {
            INFO(to);
            SIPMessage other = SIPMessage::request("BYE", "sip:01.001.00001.p25dr");
            other.addHeader("To", to);
            REQUIRE(*SIPTransactionLayer::makeResponse(other, 200U, "OK", "5c").getHeader("To") == to);
        }

        // a tag inside the URI is not the To's tag
        SIPMessage inner = SIPMessage::request("BYE", "sip:01.001.00001.p25dr");
        inner.addHeader("To", "<sip:a@p25dr;tag=x>");
        REQUIRE(*SIPTransactionLayer::makeResponse(inner, 200U, "OK", "5c").getHeader("To") ==
            "<sip:a@p25dr;tag=x>;tag=5c");
    }
}
