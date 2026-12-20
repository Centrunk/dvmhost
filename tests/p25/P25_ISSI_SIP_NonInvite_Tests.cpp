// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/ISSIDefines.h"
#include "common/p25/issi/SIPMessage.h"
#include "common/p25/issi/SIPNonInviteTransaction.h"
#include "common/p25/issi/SIPTimers.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// Expected timings follow the RFC 3261 17.1.2.2 and 17.2.2 state machines with the TIA-102.BACA-B Table 58
// defaults: T1 500 ms, T2 4 s, and T4 5 s from RFC 3261 Table 4.

namespace
{
    const char VIA[] = "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK7a83e5750418bce23d5106b4c06cc632.2";
    const uint32_t STEP_MS = 100U;

    /* Records each datagram sent, with the time it was sent, and fails sends on request. */
    struct Wire {
        uint32_t now = 0U;
        bool fail = false;
        std::vector<uint32_t> times;
        std::vector<std::string> datagrams;

        /* Makes a sender that records onto this wire. */
        std::function<bool(const std::string&)> sender()
        {
            return [this](const std::string& datagram) {
                if (fail)
                    return false;

                times.push_back(now);
                datagrams.push_back(datagram);
                return true;
            };
        }
    };

    /* Builds a request with the given method, Via and CSeq. */
    SIPMessage makeRequest(const std::string& method, const std::string& via = VIA, const std::string& cseq = "")
    {
        SIPMessage request = SIPMessage::request(method, "sip:01.001.00001.p25dr");
        if (!via.empty())
            request.addHeader("Via", via);
        request.addHeader("CSeq", cseq.empty() ? ("1 " + method) : cseq);
        return request;
    }

    /* Builds a response with the given status. */
    SIPMessage makeResponse(uint16_t status, const std::string& reason = "OK")
    {
        SIPMessage response = SIPMessage::response(status, reason);
        response.addHeader("Via", VIA);
        response.addHeader("CSeq", "1 REGISTER");
        return response;
    }

    /* Clocks a client in STEP_MS steps until a time, keeping the wire's clock in step. */
    void runClient(SIPNonInviteClient& client, Wire& wire, uint32_t until)
    {
        while (wire.now < until) {
            wire.now += STEP_MS;
            client.clock(STEP_MS);
        }
    }

    /* Clocks a server in STEP_MS steps until a time, keeping the wire's clock in step. */
    void runServer(SIPNonInviteServer& server, Wire& wire, uint32_t until)
    {
        while (wire.now < until) {
            wire.now += STEP_MS;
            server.clock(STEP_MS);
        }
    }
} // namespace

TEST_CASE("ISSI non-INVITE client transactions follow RFC 3261 17.1.2", "[p25][issi][sip]")
{
    SIPTimers timers;

    SECTION("an unanswered request is retransmitted from T1 up to T2 and times out on Timer F") {
        Wire wire;
        SIPNonInviteClient client(timers, wire.sender());
        REQUIRE(client.start(makeRequest("REGISTER")));
        REQUIRE(client.getState() == TransactionState::TRYING);

        runClient(client, wire, 31900U);
        REQUIRE_FALSE(client.isTerminated());

        runClient(client, wire, 32000U);
        REQUIRE(client.isTerminated());
        REQUIRE(client.getError() == TransactionError::TIMEOUT);

        const std::vector<uint32_t> expected = { 0U, 500U, 1500U, 3500U, 7500U, 11500U, 15500U, 19500U, 23500U,
            27500U, 31500U };
        REQUIRE(wire.times == expected);
        REQUIRE(client.getRetransmissions() == 10U);

        // every retransmission is the request as first sent
        for (const std::string& datagram : wire.datagrams)
            REQUIRE(datagram == wire.datagrams.front());

        std::string encoded;
        REQUIRE(makeRequest("REGISTER").encode(encoded));
        REQUIRE(wire.datagrams.front() == encoded);

        // nothing more once terminated
        runClient(client, wire, 40000U);
        REQUIRE(wire.times.size() == expected.size());
    }

    SECTION("after a provisional response, retransmission continues at T2") {
        Wire wire;
        SIPNonInviteClient client(timers, wire.sender());
        REQUIRE(client.start(makeRequest("REGISTER")));

        runClient(client, wire, 200U);
        REQUIRE(client.receive(makeResponse(183U, "Session Progress")));
        REQUIRE(client.getState() == TransactionState::PROCEEDING);

        // a further provisional response also reaches the transaction user
        REQUIRE(client.receive(makeResponse(183U, "Session Progress")));

        runClient(client, wire, 13000U);
        const std::vector<uint32_t> expected = { 0U, 500U, 4500U, 8500U, 12500U };
        REQUIRE(wire.times == expected);

        // Timer F still runs from the start of the transaction
        runClient(client, wire, 32000U);
        REQUIRE(client.getError() == TransactionError::TIMEOUT);
    }

    SECTION("a final response completes the transaction, and its retransmissions are absorbed until Timer K") {
        Wire wire;
        SIPNonInviteClient client(timers, wire.sender());
        REQUIRE(client.start(makeRequest("REGISTER")));

        runClient(client, wire, 700U);
        REQUIRE(client.receive(makeResponse(200U)));
        REQUIRE(client.getState() == TransactionState::COMPLETED);
        REQUIRE(client.getError() == TransactionError::NONE);

        REQUIRE_FALSE(client.receive(makeResponse(200U)));
        REQUIRE_FALSE(client.receive(makeResponse(183U, "Session Progress")));
        REQUIRE_FALSE(client.receive(makeResponse(404U, "Not Found")));

        // no retransmission and no timeout after the final response
        runClient(client, wire, 5600U);
        REQUIRE(client.getState() == TransactionState::COMPLETED);
        runClient(client, wire, 5700U);
        REQUIRE(client.isTerminated());
        REQUIRE(client.getError() == TransactionError::NONE);

        const std::vector<uint32_t> expected = { 0U, 500U };
        REQUIRE(wire.times == expected);
    }

    SECTION("every final class completes the transaction") {
        const uint16_t finals[] = { 200U, 302U, 403U, 500U, 606U, 699U };
        for (uint16_t status : finals) {
            INFO(status);
            Wire wire;
            SIPNonInviteClient client(timers, wire.sender());
            REQUIRE(client.start(makeRequest("BYE")));
            REQUIRE(client.receive(makeResponse(status, "Final")));
            REQUIRE(client.getState() == TransactionState::COMPLETED);
        }
    }

    SECTION("a final response without a provisional one completes from TRYING") {
        Wire wire;
        SIPNonInviteClient client(timers, wire.sender());
        REQUIRE(client.start(makeRequest("MESSAGE")));
        REQUIRE(client.receive(makeResponse(405U, "Method Not Allowed")));
        REQUIRE(client.getState() == TransactionState::COMPLETED);
    }

    SECTION("an OPTIONS poll may time out after T1 (TIA-102.BACA-B 8.3)") {
        Wire wire;
        SIPNonInviteClient client(timers, wire.sender(), timers.getT1());
        REQUIRE(client.start(makeRequest("OPTIONS")));

        runClient(client, wire, 400U);
        REQUIRE_FALSE(client.isTerminated());
        runClient(client, wire, 500U);
        REQUIRE(client.getError() == TransactionError::TIMEOUT);

        // Timer F wins over Timer E when both expire together
        REQUIRE(client.getRetransmissions() == 0U);
        REQUIRE(wire.times.size() == 1U);
    }

    SECTION("an agreed T1 and T2 set the retransmission schedule") {
        SIPTimers agreed;
        REQUIRE(agreed.set(200U, 1000U, 5000U));

        Wire wire;
        SIPNonInviteClient client(agreed, wire.sender());
        REQUIRE(client.start(makeRequest("REGISTER")));
        runClient(client, wire, 4000U);

        const std::vector<uint32_t> expected = { 0U, 200U, 600U, 1400U, 2400U, 3400U };
        REQUIRE(wire.times == expected);

        runClient(client, wire, 12800U);
        REQUIRE(client.getError() == TransactionError::TIMEOUT);
    }

    SECTION("a long gap between clocks times out without a burst of retransmissions") {
        Wire wire;
        SIPNonInviteClient client(timers, wire.sender());
        REQUIRE(client.start(makeRequest("REGISTER")));

        client.clock(40000U);
        REQUIRE(client.getError() == TransactionError::TIMEOUT);
        REQUIRE(wire.times.size() == 1U);
    }

    SECTION("a failed send terminates the transaction with a transport error (RFC 3261 17.1.4)") {
        Wire first;
        first.fail = true;
        SIPNonInviteClient atStart(timers, first.sender());
        REQUIRE_FALSE(atStart.start(makeRequest("REGISTER")));
        REQUIRE(atStart.isTerminated());
        REQUIRE(atStart.getError() == TransactionError::TRANSPORT);
        REQUIRE_FALSE(atStart.receive(makeResponse(200U)));

        Wire later;
        SIPNonInviteClient onRetransmit(timers, later.sender());
        REQUIRE(onRetransmit.start(makeRequest("REGISTER")));
        later.fail = true;
        runClient(onRetransmit, later, 500U);
        REQUIRE(onRetransmit.isTerminated());
        REQUIRE(onRetransmit.getError() == TransactionError::TRANSPORT);
    }

    SECTION("requests that cannot start a non-INVITE transaction are refused") {
        Wire wire;
        SIPNonInviteClient client(timers, wire.sender());

        REQUIRE_FALSE(client.start(makeRequest("INVITE")));
        REQUIRE_FALSE(client.start(makeRequest("ACK")));
        REQUIRE_FALSE(client.start(makeResponse(200U)));
        REQUIRE_FALSE(client.start(makeRequest("REGISTER", "")));
        REQUIRE_FALSE(client.start(makeRequest("REGISTER", "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK")));
        REQUIRE_FALSE(client.start(makeRequest("REGISTER", VIA, "1 OPTIONS")));
        REQUIRE_FALSE(client.start(makeRequest("REGISTER", VIA, "REGISTER")));

        SIPMessage unencodable = makeRequest("REGISTER");
        unencodable.addHeader("Subject", "two\r\nlines");
        REQUIRE_FALSE(client.start(unencodable));

        // a refused request leaves the transaction unstarted, sending nothing and never timing out
        REQUIRE(wire.datagrams.empty());
        REQUIRE(client.getState() == TransactionState::TRYING);
        REQUIRE_FALSE(client.receive(makeResponse(200U)));
        client.clock(40000U);
        REQUIRE_FALSE(client.isTerminated());

        // it can still start once, and only once
        REQUIRE(client.start(makeRequest("REGISTER")));
        REQUIRE_FALSE(client.start(makeRequest("REGISTER")));
        REQUIRE(wire.datagrams.size() == 1U);

        SIPNonInviteClient noSender(timers, nullptr);
        REQUIRE_FALSE(noSender.start(makeRequest("REGISTER")));
    }

    SECTION("a request is not a response") {
        Wire wire;
        SIPNonInviteClient client(timers, wire.sender());
        REQUIRE(client.start(makeRequest("REGISTER")));
        REQUIRE_FALSE(client.receive(makeRequest("REGISTER")));
        REQUIRE(client.getState() == TransactionState::TRYING);
    }
}

TEST_CASE("ISSI non-INVITE server transactions follow RFC 3261 17.2.2", "[p25][issi][sip]")
{
    SIPTimers timers;

    SECTION("retransmissions are discarded until there is a response, then answered with the last one") {
        Wire wire;
        SIPNonInviteServer server(timers, wire.sender());
        REQUIRE(server.getState() == TransactionState::TRYING);

        server.receiveRetransmission();
        REQUIRE(wire.datagrams.empty());

        std::string trying;
        std::string progress;
        std::string ok;
        REQUIRE(makeResponse(100U, "Trying").encode(trying));
        REQUIRE(makeResponse(183U, "Session Progress").encode(progress));
        REQUIRE(makeResponse(200U).encode(ok));

        REQUIRE(server.respond(makeResponse(100U, "Trying")));
        REQUIRE(server.getState() == TransactionState::PROCEEDING);
        server.receiveRetransmission();

        REQUIRE(server.respond(makeResponse(183U, "Session Progress")));
        server.receiveRetransmission();

        REQUIRE(server.respond(makeResponse(200U)));
        REQUIRE(server.getState() == TransactionState::COMPLETED);
        REQUIRE(server.getLastStatus() == 200U);
        server.receiveRetransmission();
        server.receiveRetransmission();

        const std::vector<std::string> expected = { trying, trying, progress, progress, ok, ok, ok };
        REQUIRE(wire.datagrams == expected);
    }

    SECTION("responses after the final one are discarded") {
        Wire wire;
        SIPNonInviteServer server(timers, wire.sender());
        REQUIRE(server.respond(makeResponse(403U, "Forbidden")));
        REQUIRE_FALSE(server.respond(makeResponse(200U)));
        REQUIRE_FALSE(server.respond(makeResponse(183U, "Session Progress")));
        REQUIRE(server.getLastStatus() == 403U);

        server.receiveRetransmission();
        REQUIRE(wire.datagrams.size() == 2U);
        REQUIRE(wire.datagrams[1U] == wire.datagrams[0U]);
    }

    SECTION("Timer J ends a completed transaction after 64*T1") {
        Wire wire;
        SIPNonInviteServer server(timers, wire.sender());
        runServer(server, wire, 1000U);
        REQUIRE(server.respond(makeResponse(200U)));

        runServer(server, wire, 32900U);
        REQUIRE(server.getState() == TransactionState::COMPLETED);
        runServer(server, wire, 33000U);
        REQUIRE(server.isTerminated());
        REQUIRE(server.getError() == TransactionError::NONE);

        // a terminated transaction answers nothing
        server.receiveRetransmission();
        REQUIRE(wire.datagrams.size() == 1U);
        REQUIRE_FALSE(server.respond(makeResponse(200U)));
    }

    SECTION("a transaction the user never answers ends after 64*T1") {
        Wire wire;
        SIPNonInviteServer unanswered(timers, wire.sender());
        runServer(unanswered, wire, 31900U);
        REQUIRE_FALSE(unanswered.isTerminated());
        runServer(unanswered, wire, 32000U);
        REQUIRE(unanswered.isTerminated());
        REQUIRE(unanswered.getError() == TransactionError::UNANSWERED);

        // a provisional response alone does not stop the bound
        Wire other;
        SIPNonInviteServer provisional(timers, other.sender());
        REQUIRE(provisional.respond(makeResponse(183U, "Session Progress")));
        runServer(provisional, other, 32000U);
        REQUIRE(provisional.getError() == TransactionError::UNANSWERED);
    }

    SECTION("a failed send terminates the transaction with a transport error (RFC 3261 17.2.4)") {
        Wire first;
        first.fail = true;
        SIPNonInviteServer onRespond(timers, first.sender());
        REQUIRE_FALSE(onRespond.respond(makeResponse(200U)));
        REQUIRE(onRespond.isTerminated());
        REQUIRE(onRespond.getError() == TransactionError::TRANSPORT);

        Wire later;
        SIPNonInviteServer onResend(timers, later.sender());
        REQUIRE(onResend.respond(makeResponse(200U)));
        later.fail = true;
        onResend.receiveRetransmission();
        REQUIRE(onResend.isTerminated());
        REQUIRE(onResend.getError() == TransactionError::TRANSPORT);
    }

    SECTION("messages that are not responses are refused and change nothing") {
        Wire wire;
        SIPNonInviteServer server(timers, wire.sender());
        REQUIRE_FALSE(server.respond(makeRequest("REGISTER")));
        REQUIRE_FALSE(server.respond(SIPMessage::response(99U, "Low")));
        REQUIRE_FALSE(server.respond(SIPMessage::response(700U, "High")));
        REQUIRE_FALSE(server.respond(SIPMessage::response(200U, "Bad\r\nReason")));
        REQUIRE(server.getState() == TransactionState::TRYING);
        REQUIRE(server.getLastStatus() == 0U);
        REQUIRE(wire.datagrams.empty());

        SIPNonInviteServer noSender(timers, nullptr);
        REQUIRE_FALSE(noSender.respond(makeResponse(200U)));
        REQUIRE(noSender.getState() == TransactionState::TRYING);
    }
}
