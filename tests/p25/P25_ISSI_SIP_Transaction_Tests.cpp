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
#include "common/p25/issi/SIPTimers.h"
#include "common/p25/issi/SIPTransactionKey.h"

#include <catch2/catch_test_macros.hpp>

#include <map>
#include <string>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// Timer values are RFC 3261 Table 4 and TIA-102.BACA-B Table 58; the matching rules are RFC 3261 17.1.3, 17.2.3
// and 9.2. The Via values are the ISSI form of TIA-102.BACA-B 3.5.17.

namespace
{
    const char VIA_A[] = "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK7a83e5750418bce23d5106b4c06cc632.2";
    const char VIA_B[] = "SIP/2.0/UDP 02.001.00001.p25dr;branch=z9hG4bK7a83e5750418bce23d5106b4c06cc632.2";

    /* Builds a request carrying the given Via and CSeq values. */
    SIPMessage makeRequest(const std::string& method, const std::string& via, const std::string& cseq)
    {
        SIPMessage request = SIPMessage::request(method, "sip:01.001.00001.p25dr");
        if (!via.empty())
            request.addHeader("Via", via);
        if (!cseq.empty())
            request.addHeader("CSeq", cseq);
        return request;
    }

    /* Builds a response carrying the given Via and CSeq values. */
    SIPMessage makeResponse(uint16_t status, const std::string& via, const std::string& cseq)
    {
        SIPMessage response = SIPMessage::response(status, "OK");
        if (!via.empty())
            response.addHeader("Via", via);
        if (!cseq.empty())
            response.addHeader("CSeq", cseq);
        return response;
    }

    /* Decodes a datagram. */
    bool decodeText(const std::string& text, SIPMessage& message)
    {
        return message.decode((const uint8_t*)text.data(), (uint32_t)text.length());
    }
} // namespace

TEST_CASE("ISSI SIP timers derive the RFC 3261 transaction timers", "[p25][issi][sip]")
{
    SECTION("defaults are TIA-102.BACA-B Table 58 and RFC 3261 Table 4") {
        SIPTimers timers;
        REQUIRE(timers.getT1() == 500U);
        REQUIRE(timers.getT2() == 4000U);
        REQUIRE(timers.getT4() == 5000U);
        REQUIRE(timers.transactionTimeout() == 32000U);
        REQUIRE(timers.timerD() == 32000U);
    }

    SECTION("Timers E and G double from T1 and hold at T2") {
        SIPTimers timers;
        const uint32_t expected[] = { 1000U, 2000U, 4000U, 4000U, 4000U };
        uint32_t interval = timers.getT1();
        for (uint32_t next : expected) {
            interval = timers.nextInterval(interval, true);
            REQUIRE(interval == next);
        }
    }

    SECTION("Timer A doubles without the T2 cap but never past Timer B") {
        SIPTimers timers;
        const uint32_t expected[] = { 1000U, 2000U, 4000U, 8000U, 16000U, 32000U, 32000U };
        uint32_t interval = timers.getT1();
        for (uint32_t next : expected) {
            interval = timers.nextInterval(interval, false);
            REQUIRE(interval == next);
        }

        REQUIRE(timers.nextInterval(0xFFFFFFFFU, false) == 32000U);
        REQUIRE(timers.nextInterval(0xFFFFFFFFU, true) == 4000U);
    }

    SECTION("an odd T2 is reached, not skipped") {
        SIPTimers timers;
        REQUIRE(timers.set(500U, 2500U, 5000U));
        REQUIRE(timers.nextInterval(1000U, true) == 2000U);
        REQUIRE(timers.nextInterval(2000U, true) == 2500U);
        REQUIRE(timers.nextInterval(1250U, true) == 2500U);
        REQUIRE(timers.nextInterval(1251U, true) == 2500U);
    }

    SECTION("an agreed T1 changes every derived timer, and Timer D never falls below 32 seconds") {
        SIPTimers timers;
        REQUIRE(timers.set(1000U, 4000U, 5000U));
        REQUIRE(timers.transactionTimeout() == 64000U);
        REQUIRE(timers.timerD() == 64000U);

        REQUIRE(timers.set(100U, 4000U, 5000U));
        REQUIRE(timers.transactionTimeout() == 6400U);
        REQUIRE(timers.timerD() == 32000U);
    }

    SECTION("bounds") {
        SIPTimers timers;
        REQUIRE(timers.set(1U, 1U, 1U));
        REQUIRE(timers.set(ISSI_SIP_TIMER_MAX_MS, ISSI_SIP_TIMER_MAX_MS, ISSI_SIP_TIMER_MAX_MS));
        REQUIRE(timers.transactionTimeout() == ISSI_SIP_TIMER_MAX_MS * 64U);

        REQUIRE(timers.set(500U, 4000U, 5000U));
        REQUIRE_FALSE(timers.set(0U, 4000U, 5000U));
        REQUIRE_FALSE(timers.set(500U, 499U, 5000U));
        REQUIRE_FALSE(timers.set(500U, ISSI_SIP_TIMER_MAX_MS + 1U, 5000U));
        REQUIRE_FALSE(timers.set(ISSI_SIP_TIMER_MAX_MS + 1U, ISSI_SIP_TIMER_MAX_MS + 1U, 5000U));
        REQUIRE_FALSE(timers.set(500U, 4000U, 0U));
        REQUIRE_FALSE(timers.set(500U, 4000U, ISSI_SIP_TIMER_MAX_MS + 1U));

        // a refused set leaves the timers as they were
        REQUIRE(timers.getT1() == 500U);
        REQUIRE(timers.getT2() == 4000U);
        REQUIRE(timers.getT4() == 5000U);
    }
}

TEST_CASE("ISSI SIP responses match client transactions per RFC 3261 17.1.3", "[p25][issi][sip]")
{
    SECTION("a response matches the request by branch and CSeq method") {
        SIPTransactionKey request;
        REQUIRE(SIPTransactionKey::forClient(makeRequest("REGISTER", VIA_A, "1 REGISTER"), request));
        REQUIRE(request.getBranch() == "z9hg4bk7a83e5750418bce23d5106b4c06cc632.2");
        REQUIRE(request.getSentBy().empty());
        REQUIRE(request.getMethod() == "REGISTER");

        SIPTransactionKey response;
        REQUIRE(SIPTransactionKey::forClient(makeResponse(200U, VIA_A, "1 REGISTER"), response));
        REQUIRE(response == request);

        // the client key leaves out the sent-by, which the client wrote itself
        REQUIRE(SIPTransactionKey::forClient(makeResponse(200U, VIA_B, "1 REGISTER"), response));
        REQUIRE(response == request);

        // the CSeq number is not part of the key
        REQUIRE(SIPTransactionKey::forClient(makeResponse(200U, VIA_A, "7 REGISTER"), response));
        REQUIRE(response == request);
    }

    SECTION("a CANCEL shares its INVITE's branch but is a different transaction") {
        SIPTransactionKey invite;
        SIPTransactionKey cancel;
        REQUIRE(SIPTransactionKey::forClient(makeResponse(487U, VIA_A, "1 INVITE"), invite));
        REQUIRE(SIPTransactionKey::forClient(makeResponse(200U, VIA_A, "1 CANCEL"), cancel));
        REQUIRE(invite != cancel);
        REQUIRE(invite.getBranch() == cancel.getBranch());
    }

    SECTION("the branch is case-insensitive and the method case-sensitive") {
        SIPTransactionKey lower;
        SIPTransactionKey upper;
        REQUIRE(SIPTransactionKey::forClient(makeResponse(200U, "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bKabc",
            "1 BYE"), lower));
        REQUIRE(SIPTransactionKey::forClient(makeResponse(200U, "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bKABC",
            "1 BYE"), upper));
        REQUIRE(lower == upper);

        REQUIRE(SIPTransactionKey::forClient(makeResponse(200U, "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bKabc",
            "1 bye"), upper));
        REQUIRE(lower != upper);
    }

    SECTION("a decoded datagram with a compact Via makes the same key") {
        const std::string text =
            "SIP/2.0 200 OK\r\n"
            "v: SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK7a83e5750418bce23d5106b4c06cc632.2\r\n"
            "CSeq: 1 REGISTER\r\n"
            "Content-Length: 0\r\n"
            "\r\n";
        SIPMessage message;
        REQUIRE(decodeText(text, message));

        SIPTransactionKey decoded;
        SIPTransactionKey built;
        REQUIRE(SIPTransactionKey::forClient(message, decoded));
        REQUIRE(SIPTransactionKey::forClient(makeRequest("REGISTER", VIA_A, "1 REGISTER"), built));
        REQUIRE(decoded == built);
    }

    SECTION("messages that identify no transaction make no key") {
        SIPTransactionKey key;
        REQUIRE(SIPTransactionKey::forClient(makeRequest("BYE", VIA_A, "3 BYE"), key));
        const SIPTransactionKey before = key;

        // no Via, no CSeq, a bare cookie, no cookie, a malformed CSeq, and a line listing two Via elements
        REQUIRE_FALSE(SIPTransactionKey::forClient(makeResponse(200U, "", "1 BYE"), key));
        REQUIRE_FALSE(SIPTransactionKey::forClient(makeResponse(200U, VIA_A, ""), key));
        REQUIRE_FALSE(SIPTransactionKey::forClient(makeResponse(200U, "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK",
            "1 BYE"), key));
        REQUIRE_FALSE(SIPTransactionKey::forClient(makeResponse(200U, "SIP/2.0/UDP 01.001.00001.p25dr;branch=1234",
            "1 BYE"), key));
        REQUIRE_FALSE(SIPTransactionKey::forClient(makeResponse(200U, VIA_A, "BYE"), key));
        REQUIRE_FALSE(SIPTransactionKey::forClient(makeResponse(200U, std::string(VIA_A) + ", " + VIA_B, "1 BYE"),
            key));

        // a failed call leaves the key unchanged
        REQUIRE(key == before);
    }
}

TEST_CASE("ISSI SIP requests match server transactions per RFC 3261 17.2.3", "[p25][issi][sip]")
{
    SECTION("a retransmitted request matches by branch, sent-by and method") {
        SIPTransactionKey first;
        SIPTransactionKey again;
        REQUIRE(SIPTransactionKey::forServer(makeRequest("REGISTER", VIA_A, "1 REGISTER"), first));
        REQUIRE(first.getBranch() == "z9hg4bk7a83e5750418bce23d5106b4c06cc632.2");
        REQUIRE(first.getSentBy() == "01.001.00001.p25dr");
        REQUIRE(first.getMethod() == "REGISTER");

        REQUIRE(SIPTransactionKey::forServer(makeRequest("REGISTER", VIA_A, "1 REGISTER"), again));
        REQUIRE(again == first);
    }

    SECTION("the same branch from another RFSS is another transaction") {
        SIPTransactionKey a;
        SIPTransactionKey b;
        REQUIRE(SIPTransactionKey::forServer(makeRequest("REGISTER", VIA_A, "1 REGISTER"), a));
        REQUIRE(SIPTransactionKey::forServer(makeRequest("REGISTER", VIA_B, "1 REGISTER"), b));
        REQUIRE(a != b);
        REQUIRE((a < b) != (b < a));
    }

    SECTION("the sent-by is compared as the domain it names") {
        SIPTransactionKey upper;
        SIPTransactionKey lower;
        REQUIRE(SIPTransactionKey::forServer(makeRequest("BYE", "SIP/2.0/UDP 3F.876.004F0.p25dr;branch=z9hG4bK1",
            "2 BYE"), upper));
        REQUIRE(SIPTransactionKey::forServer(makeRequest("BYE", "SIP/2.0/UDP 3f.876.004f0.P25DR;branch=z9hG4bK1",
            "2 BYE"), lower));
        REQUIRE(upper == lower);
        REQUIRE(upper.getSentBy() == "3F.876.004F0.p25dr");
    }

    SECTION("an ACK to a non-2xx final response matches its INVITE; a CANCEL does not") {
        SIPTransactionKey invite;
        SIPTransactionKey ack;
        SIPTransactionKey cancel;
        REQUIRE(SIPTransactionKey::forServer(makeRequest("INVITE", VIA_A, "1 INVITE"), invite));
        REQUIRE(SIPTransactionKey::forServer(makeRequest("ACK", VIA_A, "1 ACK"), ack));
        REQUIRE(SIPTransactionKey::forServer(makeRequest("CANCEL", VIA_A, "1 CANCEL"), cancel));
        REQUIRE(ack == invite);
        REQUIRE(ack.getMethod() == "INVITE");
        REQUIRE(cancel != invite);
        REQUIRE(cancel.getMethod() == "CANCEL");
    }

    SECTION("a CANCEL finds the INVITE it targets (RFC 3261 9.2)") {
        SIPTransactionKey invite;
        SIPTransactionKey target;
        REQUIRE(SIPTransactionKey::forServer(makeRequest("INVITE", VIA_A, "1 INVITE"), invite));
        REQUIRE(SIPTransactionKey::forCancelTarget(makeRequest("CANCEL", VIA_A, "1 CANCEL"), target));
        REQUIRE(target == invite);

        // from another RFSS it targets nothing of ours
        REQUIRE(SIPTransactionKey::forCancelTarget(makeRequest("CANCEL", VIA_B, "1 CANCEL"), target));
        REQUIRE(target != invite);

        // only a CANCEL has a target
        SIPTransactionKey unchanged = target;
        REQUIRE_FALSE(SIPTransactionKey::forCancelTarget(makeRequest("BYE", VIA_A, "1 BYE"), target));
        REQUIRE_FALSE(SIPTransactionKey::forCancelTarget(makeResponse(200U, VIA_A, "1 CANCEL"), target));
        REQUIRE(target == unchanged);
    }

    SECTION("the server key uses the request method, not the CSeq") {
        SIPTransactionKey key;
        REQUIRE(SIPTransactionKey::forServer(makeRequest("OPTIONS", VIA_A, ""), key));
        REQUIRE(key.getMethod() == "OPTIONS");
    }

    SECTION("requests that identify no transaction make no key") {
        SIPTransactionKey key;
        REQUIRE(SIPTransactionKey::forServer(makeRequest("BYE", VIA_A, "3 BYE"), key));
        const SIPTransactionKey before = key;

        // a response, no Via, the bare cookie some peers put on the ACK for a 2xx, and a Via that is not ISSI
        REQUIRE_FALSE(SIPTransactionKey::forServer(makeResponse(200U, VIA_A, "1 BYE"), key));
        REQUIRE_FALSE(SIPTransactionKey::forServer(makeRequest("BYE", "", "1 BYE"), key));
        REQUIRE_FALSE(SIPTransactionKey::forServer(makeRequest("ACK", "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK",
            "1 ACK"), key));
        REQUIRE_FALSE(SIPTransactionKey::forServer(makeRequest("BYE", "SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK1",
            "1 BYE"), key));
        REQUIRE(key == before);
    }

    SECTION("keys index an ordered container") {
        std::map<SIPTransactionKey, int> transactions;
        SIPTransactionKey key;
        REQUIRE(SIPTransactionKey::forServer(makeRequest("INVITE", VIA_A, "1 INVITE"), key));
        transactions[key] = 1;
        REQUIRE(SIPTransactionKey::forServer(makeRequest("INVITE", VIA_B, "1 INVITE"), key));
        transactions[key] = 2;
        REQUIRE(SIPTransactionKey::forServer(makeRequest("CANCEL", VIA_A, "1 CANCEL"), key));
        transactions[key] = 3;
        REQUIRE(transactions.size() == 3U);

        REQUIRE(SIPTransactionKey::forServer(makeRequest("ACK", VIA_A, "1 ACK"), key));
        REQUIRE(transactions.count(key) == 1U);
        REQUIRE(transactions[key] == 1);

        SIPTransactionKey empty;
        REQUIRE(transactions.count(empty) == 0U);
    }
}
