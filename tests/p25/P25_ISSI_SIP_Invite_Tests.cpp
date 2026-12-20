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
#include "common/p25/issi/SIPInviteTransaction.h"
#include "common/p25/issi/SIPMessage.h"
#include "common/p25/issi/SIPTimers.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// Expected timings follow the RFC 3261 17.1.1 and 17.2.1 state machines with the RFC 6026 Accepted state and
// the TIA-102.BACA-B Table 58 defaults (T1 500 ms, T2 4 s), with T4 5 s from RFC 3261 Table 4.

namespace
{
    const char VIA[] = "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK7a83e5750418bce23d5106b4c06cc632.2";
    const char URI[] = "sip:TIA-P25-U2Udest@01.001.00001.p25dr";
    const char ROUTE[] = "<sip:TIA-P25-U2Uorig@02.001.00001.p25dr;lr>";
    const char FROM[] = "<sip:0000100100000001@p25dr;user=TIA-P25-SU>;tag=1a2b";
    const char TO[] = "<sip:0000100100000002@p25dr;user=TIA-P25-SU>";
    const char TO_TAGGED[] = "<sip:0000100100000002@p25dr;user=TIA-P25-SU>;tag=9f8e";
    const char CALL_ID[] = "8a3c01f2.00000001@p25dr";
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

    /* Builds an INVITE with the given method name, Via and CSeq. */
    SIPMessage makeInvite(const std::string& method = "INVITE", const std::string& via = VIA,
        const std::string& cseq = "1 INVITE")
    {
        SIPMessage request = SIPMessage::request(method, URI);
        if (!via.empty())
            request.addHeader("Via", via);
        request.addHeader("Max-Forwards", "70");
        request.addHeader("Route", ROUTE);
        request.addHeader("From", FROM);
        request.addHeader("To", TO);
        request.addHeader("Call-ID", CALL_ID);
        request.addHeader("CSeq", cseq);
        return request;
    }

    /* Builds a response to the INVITE with the given status, with or without a To header. */
    SIPMessage makeResponse(uint16_t status, const std::string& reason, bool withTo = true)
    {
        SIPMessage response = SIPMessage::response(status, reason);
        response.addHeader("Via", VIA);
        response.addHeader("From", FROM);
        if (withTo)
            response.addHeader("To", TO_TAGGED);
        response.addHeader("Call-ID", CALL_ID);
        response.addHeader("CSeq", "1 INVITE");
        return response;
    }

    /* Clocks a transaction in STEP_MS steps until a time, keeping the wire's clock in step. */
    template <typename T>
    void run(T& transaction, Wire& wire, uint32_t until)
    {
        while (wire.now < until) {
            wire.now += STEP_MS;
            transaction.clock(STEP_MS);
        }
    }

    /* Encodes a message, for comparison with what was sent. */
    std::string encoded(const SIPMessage& message)
    {
        std::string text;
        REQUIRE(message.encode(text));
        return text;
    }
} // namespace

TEST_CASE("ISSI INVITE client transactions follow RFC 3261 17.1.1 and RFC 6026", "[p25][issi][sip]")
{
    SIPTimers timers;

    SECTION("an unanswered INVITE is retransmitted on a doubling Timer A and times out on Timer B") {
        Wire wire;
        SIPInviteClient client(timers, wire.sender());
        REQUIRE(client.start(makeInvite()));
        REQUIRE(client.getState() == TransactionState::CALLING);

        run(client, wire, 31900U);
        REQUIRE_FALSE(client.isTerminated());
        run(client, wire, 32000U);
        REQUIRE(client.isTerminated());
        REQUIRE(client.getError() == TransactionError::TIMEOUT);

        // Timer A is not held at T2
        const std::vector<uint32_t> expected = { 0U, 500U, 1500U, 3500U, 7500U, 15500U, 31500U };
        REQUIRE(wire.times == expected);
        REQUIRE(client.getRetransmissions() == 6U);
        for (const std::string& datagram : wire.datagrams)
            REQUIRE(datagram == encoded(makeInvite()));
    }

    SECTION("a provisional response stops retransmission and Timer B (TIA-102.BACA-B 6.4.1.2)") {
        Wire wire;
        SIPInviteClient client(timers, wire.sender());
        REQUIRE(client.start(makeInvite()));

        run(client, wire, 200U);
        REQUIRE(client.receive(makeResponse(100U, "Trying")));
        REQUIRE(client.getState() == TransactionState::PROCEEDING);
        REQUIRE(client.receive(makeResponse(180U, "Ringing")));
        REQUIRE(client.receive(makeResponse(183U, "Session Progress")));

        run(client, wire, 60000U);
        REQUIRE(client.getState() == TransactionState::PROCEEDING);
        REQUIRE(wire.times.size() == 1U);

        // the final response still completes it
        REQUIRE(client.receive(makeResponse(200U, "OK")));
        REQUIRE(client.getState() == TransactionState::ACCEPTED);
    }

    SECTION("a non-2xx final response is acknowledged by the transaction, and again on each retransmission") {
        Wire wire;
        SIPInviteClient client(timers, wire.sender());
        REQUIRE(client.start(makeInvite()));

        run(client, wire, 700U);
        REQUIRE(client.receive(makeResponse(486U, "Busy Here")));
        REQUIRE(client.getState() == TransactionState::COMPLETED);
        REQUIRE(client.getError() == TransactionError::NONE);

        // RFC 3261 17.1.1.3: the INVITE's Request-URI, top Via, Route, From and Call-ID, the response's To and the
        // INVITE's CSeq number with ACK
        const std::string ack =
            "ACK sip:TIA-P25-U2Udest@01.001.00001.p25dr SIP/2.0\r\n"
            "Via: SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK7a83e5750418bce23d5106b4c06cc632.2\r\n"
            "Max-Forwards: 70\r\n"
            "Route: <sip:TIA-P25-U2Uorig@02.001.00001.p25dr;lr>\r\n"
            "From: <sip:0000100100000001@p25dr;user=TIA-P25-SU>;tag=1a2b\r\n"
            "To: <sip:0000100100000002@p25dr;user=TIA-P25-SU>;tag=9f8e\r\n"
            "Call-ID: 8a3c01f2.00000001@p25dr\r\n"
            "CSeq: 1 ACK\r\n"
            "Content-Length: 0\r\n"
            "\r\n";
        REQUIRE(wire.datagrams.size() == 3U);
        REQUIRE(wire.datagrams[2U] == ack);
        REQUIRE(wire.times[2U] == 700U);

        // a retransmitted final response is acknowledged again and not passed up
        run(client, wire, 2000U);
        REQUIRE_FALSE(client.receive(makeResponse(486U, "Busy Here")));
        REQUIRE(wire.datagrams.size() == 4U);
        REQUIRE(wire.datagrams[3U] == ack);

        // nothing else is passed up or sent
        REQUIRE_FALSE(client.receive(makeResponse(200U, "OK")));
        REQUIRE_FALSE(client.receive(makeResponse(180U, "Ringing")));
        REQUIRE(wire.datagrams.size() == 4U);

        // Timer D, 32 seconds from the final response
        run(client, wire, 32600U);
        REQUIRE(client.getState() == TransactionState::COMPLETED);
        run(client, wire, 32700U);
        REQUIRE(client.isTerminated());
        REQUIRE(client.getError() == TransactionError::NONE);
    }

    SECTION("an ACK without Max-Forwards or Route in the INVITE still carries Max-Forwards") {
        SIPMessage invite = SIPMessage::request("INVITE", URI);
        invite.addHeader("Via", VIA);
        invite.addHeader("From", FROM);
        invite.addHeader("To", TO);
        invite.addHeader("Call-ID", CALL_ID);
        invite.addHeader("CSeq", "7 INVITE");

        Wire wire;
        SIPInviteClient client(timers, wire.sender());
        REQUIRE(client.start(invite));
        REQUIRE(client.receive(makeResponse(606U, "Not Acceptable")));

        SIPMessage ack;
        const std::string& text = wire.datagrams.back();
        REQUIRE(ack.decode((const uint8_t*)text.data(), (uint32_t)text.length()));
        REQUIRE(ack.getMethod() == "ACK");
        REQUIRE(*ack.getHeader("Max-Forwards") == "70");
        REQUIRE(*ack.getHeader("CSeq") == "7 ACK");
        REQUIRE(ack.getHeaders("Route").empty());
    }

    SECTION("every failure class completes the transaction") {
        const uint16_t failures[] = { 302U, 404U, 487U, 491U, 500U, 606U, 699U };
        for (uint16_t status : failures) {
            INFO(status);
            Wire wire;
            SIPInviteClient client(timers, wire.sender());
            REQUIRE(client.start(makeInvite()));
            REQUIRE(client.receive(makeResponse(status, "Failure")));
            REQUIRE(client.getState() == TransactionState::COMPLETED);
            REQUIRE(wire.datagrams.size() == 2U);
        }
    }

    SECTION("a 2xx moves to ACCEPTED, where every 2xx retransmission goes up until Timer M") {
        Wire wire;
        SIPInviteClient client(timers, wire.sender());
        REQUIRE(client.start(makeInvite()));

        run(client, wire, 1000U);
        REQUIRE(client.receive(makeResponse(200U, "OK")));
        REQUIRE(client.getState() == TransactionState::ACCEPTED);

        // no ACK from the transaction itself; the transaction user acknowledges a 2xx
        REQUIRE(wire.datagrams.size() == 2U);

        REQUIRE(client.receive(makeResponse(200U, "OK")));
        REQUIRE(client.receive(makeResponse(200U, "OK")));
        REQUIRE_FALSE(client.receive(makeResponse(486U, "Busy Here")));
        REQUIRE_FALSE(client.receive(makeResponse(183U, "Session Progress")));

        // no INVITE retransmission after the 2xx
        run(client, wire, 32900U);
        REQUIRE(wire.datagrams.size() == 2U);
        REQUIRE(client.getState() == TransactionState::ACCEPTED);
        run(client, wire, 33000U);
        REQUIRE(client.isTerminated());
        REQUIRE(client.getError() == TransactionError::NONE);
        REQUIRE_FALSE(client.receive(makeResponse(200U, "OK")));
    }

    SECTION("a final response without a To cannot be acknowledged and is ignored") {
        Wire wire;
        SIPInviteClient client(timers, wire.sender());
        REQUIRE(client.start(makeInvite()));
        REQUIRE_FALSE(client.receive(makeResponse(486U, "Busy Here", false)));
        REQUIRE(client.getState() == TransactionState::CALLING);

        // retransmission carries on
        run(client, wire, 500U);
        REQUIRE(wire.datagrams.size() == 2U);
    }

    SECTION("an agreed T1 scales Timers A and B, and Timer D keeps its 32 second floor") {
        SIPTimers agreed;
        REQUIRE(agreed.set(100U, 4000U, 5000U));

        Wire wire;
        SIPInviteClient client(agreed, wire.sender());
        REQUIRE(client.start(makeInvite()));
        run(client, wire, 6400U);
        REQUIRE(client.getError() == TransactionError::TIMEOUT);

        const std::vector<uint32_t> expected = { 0U, 100U, 300U, 700U, 1500U, 3100U, 6300U };
        REQUIRE(wire.times == expected);

        Wire other;
        SIPInviteClient failed(agreed, other.sender());
        REQUIRE(failed.start(makeInvite()));
        REQUIRE(failed.receive(makeResponse(486U, "Busy Here")));
        run(failed, other, 31900U);
        REQUIRE(failed.getState() == TransactionState::COMPLETED);
        run(failed, other, 32000U);
        REQUIRE(failed.isTerminated());
    }

    SECTION("a failed send terminates the transaction with a transport error (RFC 3261 17.1.4)") {
        Wire first;
        first.fail = true;
        SIPInviteClient atStart(timers, first.sender());
        REQUIRE_FALSE(atStart.start(makeInvite()));
        REQUIRE(atStart.getError() == TransactionError::TRANSPORT);

        Wire later;
        SIPInviteClient onRetransmit(timers, later.sender());
        REQUIRE(onRetransmit.start(makeInvite()));
        later.fail = true;
        run(onRetransmit, later, 500U);
        REQUIRE(onRetransmit.getError() == TransactionError::TRANSPORT);

        // the final response still goes up when its ACK cannot be sent
        Wire onAck;
        SIPInviteClient failedAck(timers, onAck.sender());
        REQUIRE(failedAck.start(makeInvite()));
        onAck.fail = true;
        REQUIRE(failedAck.receive(makeResponse(486U, "Busy Here")));
        REQUIRE(failedAck.isTerminated());
        REQUIRE(failedAck.getError() == TransactionError::TRANSPORT);
    }

    SECTION("requests that cannot start an INVITE transaction are refused") {
        Wire wire;
        SIPInviteClient client(timers, wire.sender());

        REQUIRE_FALSE(client.start(makeInvite("BYE", VIA, "1 BYE")));
        REQUIRE_FALSE(client.start(makeInvite("ACK", VIA, "1 ACK")));
        REQUIRE_FALSE(client.start(makeResponse(200U, "OK")));
        REQUIRE_FALSE(client.start(makeInvite("INVITE", "")));
        REQUIRE_FALSE(client.start(makeInvite("INVITE", "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK")));
        REQUIRE_FALSE(client.start(makeInvite("INVITE", VIA, "1 BYE")));

        SIPMessage unencodable = makeInvite();
        unencodable.addHeader("Subject", "two\r\nlines");
        REQUIRE_FALSE(client.start(unencodable));

        REQUIRE(wire.datagrams.empty());
        REQUIRE_FALSE(client.receive(makeResponse(200U, "OK")));
        client.clock(40000U);
        REQUIRE_FALSE(client.isTerminated());

        REQUIRE(client.start(makeInvite()));
        REQUIRE_FALSE(client.start(makeInvite()));
        REQUIRE_FALSE(client.receive(makeInvite()));
        REQUIRE(wire.datagrams.size() == 1U);

        SIPInviteClient noSender(timers, nullptr);
        REQUIRE_FALSE(noSender.start(makeInvite()));
    }
}

TEST_CASE("ISSI INVITE server transactions follow RFC 3261 17.2.1 and RFC 6026", "[p25][issi][sip]")
{
    SIPTimers timers;

    SECTION("a retransmitted INVITE is answered with the last provisional response, and not before one") {
        Wire wire;
        SIPInviteServer server(timers, wire.sender());
        REQUIRE(server.getState() == TransactionState::PROCEEDING);

        server.receiveRetransmission();
        REQUIRE(wire.datagrams.empty());

        REQUIRE(server.respond(makeResponse(100U, "Trying")));
        REQUIRE(server.respond(makeResponse(180U, "Ringing")));
        server.receiveRetransmission();
        REQUIRE(server.getState() == TransactionState::PROCEEDING);

        const std::vector<std::string> expected = { encoded(makeResponse(100U, "Trying")),
            encoded(makeResponse(180U, "Ringing")), encoded(makeResponse(180U, "Ringing")) };
        REQUIRE(wire.datagrams == expected);

        // provisional responses start no timers
        run(server, wire, 60000U);
        REQUIRE(server.getState() == TransactionState::PROCEEDING);
        REQUIRE(wire.datagrams.size() == 3U);
    }

    SECTION("a non-2xx final response is retransmitted on Timer G until its ACK, then Timer I ends it") {
        Wire wire;
        SIPInviteServer server(timers, wire.sender());
        REQUIRE(server.respond(makeResponse(486U, "Busy Here")));
        REQUIRE(server.getState() == TransactionState::COMPLETED);
        REQUIRE(server.getLastStatus() == 486U);

        run(server, wire, 4000U);
        const std::vector<uint32_t> expected = { 0U, 500U, 1500U, 3500U };
        REQUIRE(wire.times == expected);

        // a retransmitted INVITE is answered with the final response too
        server.receiveRetransmission();
        REQUIRE(wire.datagrams.size() == 5U);
        for (const std::string& datagram : wire.datagrams)
            REQUIRE(datagram == encoded(makeResponse(486U, "Busy Here")));

        REQUIRE(server.receiveAck());
        REQUIRE(server.getState() == TransactionState::CONFIRMED);
        REQUIRE_FALSE(server.receiveAck());

        // no retransmission once acknowledged, and nothing answered
        server.receiveRetransmission();
        run(server, wire, 8900U);
        REQUIRE(wire.datagrams.size() == 5U);
        REQUIRE(server.getState() == TransactionState::CONFIRMED);

        run(server, wire, 9000U);
        REQUIRE(server.isTerminated());
        REQUIRE(server.getError() == TransactionError::NONE);
    }

    SECTION("a non-2xx final response never acknowledged ends on Timer H") {
        Wire wire;
        SIPInviteServer server(timers, wire.sender());
        REQUIRE(server.respond(makeResponse(404U, "Not Found")));

        run(server, wire, 31900U);
        REQUIRE(server.getState() == TransactionState::COMPLETED);
        run(server, wire, 32000U);
        REQUIRE(server.isTerminated());
        REQUIRE(server.getError() == TransactionError::NO_ACK);

        const std::vector<uint32_t> expected = { 0U, 500U, 1500U, 3500U, 7500U, 11500U, 15500U, 19500U, 23500U,
            27500U, 31500U };
        REQUIRE(wire.times == expected);
        REQUIRE(server.getRetransmissions() == 10U);
        REQUIRE_FALSE(server.receiveAck());
    }

    SECTION("a 2xx is retransmitted until its ACK (RFC 3261 13.3.1.4), and ACCEPTED lasts until Timer L") {
        Wire wire;
        SIPInviteServer server(timers, wire.sender());
        REQUIRE(server.respond(makeResponse(200U, "OK")));
        REQUIRE(server.getState() == TransactionState::ACCEPTED);

        run(server, wire, 2000U);
        const std::vector<uint32_t> expected = { 0U, 500U, 1500U };
        REQUIRE(wire.times == expected);

        // RFC 6026 7.1: a retransmitted INVITE is absorbed
        server.receiveRetransmission();
        REQUIRE(wire.datagrams.size() == 3U);

        REQUIRE(server.receiveAck());
        REQUIRE(server.getState() == TransactionState::ACCEPTED);
        REQUIRE_FALSE(server.receiveAck());

        run(server, wire, 31900U);
        REQUIRE(wire.datagrams.size() == 3U);
        REQUIRE(server.getState() == TransactionState::ACCEPTED);

        run(server, wire, 32000U);
        REQUIRE(server.isTerminated());
        REQUIRE(server.getError() == TransactionError::NONE);
    }

    SECTION("a 2xx never acknowledged ends with NO_ACK, for the user to send BYE (TIA-102.BACA-B 6.4.1.5)") {
        Wire wire;
        SIPInviteServer server(timers, wire.sender());
        REQUIRE(server.respond(makeResponse(200U, "OK")));

        run(server, wire, 32000U);
        REQUIRE(server.isTerminated());
        REQUIRE(server.getError() == TransactionError::NO_ACK);
        REQUIRE(server.getRetransmissions() == 10U);
    }

    SECTION("responses after the final one are discarded") {
        Wire wire;
        SIPInviteServer server(timers, wire.sender());
        REQUIRE(server.respond(makeResponse(200U, "OK")));
        REQUIRE_FALSE(server.respond(makeResponse(200U, "OK")));
        REQUIRE_FALSE(server.respond(makeResponse(487U, "Request Terminated")));
        REQUIRE_FALSE(server.respond(makeResponse(180U, "Ringing")));
        REQUIRE(server.getLastStatus() == 200U);
        REQUIRE(wire.datagrams.size() == 1U);
    }

    SECTION("an ACK with nothing to acknowledge is ignored") {
        Wire wire;
        SIPInviteServer server(timers, wire.sender());
        REQUIRE_FALSE(server.receiveAck());
        REQUIRE(server.respond(makeResponse(183U, "Session Progress")));
        REQUIRE_FALSE(server.receiveAck());
        REQUIRE(server.getState() == TransactionState::PROCEEDING);
    }

    SECTION("a failed send terminates the transaction with a transport error (RFC 3261 17.2.4)") {
        Wire first;
        first.fail = true;
        SIPInviteServer onRespond(timers, first.sender());
        REQUIRE_FALSE(onRespond.respond(makeResponse(200U, "OK")));
        REQUIRE(onRespond.getError() == TransactionError::TRANSPORT);

        Wire later;
        SIPInviteServer onTimer(timers, later.sender());
        REQUIRE(onTimer.respond(makeResponse(486U, "Busy Here")));
        later.fail = true;
        run(onTimer, later, 500U);
        REQUIRE(onTimer.getError() == TransactionError::TRANSPORT);
    }

    SECTION("messages that are not responses are refused and change nothing") {
        Wire wire;
        SIPInviteServer server(timers, wire.sender());
        REQUIRE_FALSE(server.respond(makeInvite()));
        REQUIRE_FALSE(server.respond(SIPMessage::response(99U, "Low")));
        REQUIRE_FALSE(server.respond(SIPMessage::response(700U, "High")));
        REQUIRE_FALSE(server.respond(SIPMessage::response(200U, "Bad\r\nReason")));
        REQUIRE(server.getState() == TransactionState::PROCEEDING);
        REQUIRE(server.getLastStatus() == 0U);
        REQUIRE(wire.datagrams.empty());

        SIPInviteServer noSender(timers, nullptr);
        REQUIRE_FALSE(noSender.respond(makeResponse(200U, "OK")));
    }
}
