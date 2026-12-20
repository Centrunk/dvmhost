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

#include <catch2/catch_test_macros.hpp>

#include <cstring>
#include <string>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

namespace
{
    // TIA-102.CACC REG_SU_OK F1: Serving Registration REGISTER, whose 14 byte body is "r-presence:1" and CRLF
    const std::string CACC_REGISTER =
        "REGISTER sip:02.002.00002.p25dr SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK89a7\r\n"
        "Max-Forwards: 70\r\n"
        "From: <sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c19844\r\n"
        "To: <sip:00002002000011@p25dr;user=TIA-P25-SU>\r\n"
        "Call-ID: 1-5498@192.168.0.1\r\n"
        "CSeq: 1 REGISTER\r\n"
        "Contact: <sip:00002002000011@01.001.00001.p25dr;user=TIA-P25-SU>\r\n"
        "Expires: 86400\r\n"
        "Allow: ACK, BYE, CANCEL, INVITE, REGISTER\r\n"
        "Accept: application/sdp;level=1, application/x-tia-p25-issi\r\n"
        "Content-Length: 14\r\n"
        "\r\n"
        "r-presence:1\r\n";

    // TIA-102.BACA-B 8.3 example: RFSS capability poll with no body
    const std::string BACA_OPTIONS =
        "OPTIONS sip:TIA-P25-RFSSCapability@11.111.99999.p25dr;user=TIA-P25-RFSS SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 22.222.99999.p25dr;branch=z9hG4bK15ADC0.1\r\n"
        "Max-Forwards: 70\r\n"
        "To: <sip:TIA-P25-RFSSCapability@11.111.99999.p25dr;user=TIA-P25-RFSS>\r\n"
        "From: <sip:TIA-P25-RFSSCapability@22.222.99999.p25dr;user=TIA-P25-RFSS>;tag=12345\r\n"
        "Call-ID: 1.1@22.222.99999.p25dr\r\n"
        "CSeq: 1 OPTIONS\r\n"
        "Accept: application/sdp;level=1,application/x-tia-p25-issi,application/x-tia-p25-supdat\r\n"
        "Allow: ACK,BYE,CANCEL,INVITE,REGISTER,MESSAGE,OPTIONS\r\n"
        "Content-Length: 0\r\n"
        "\r\n";

    /* Decodes a text as one datagram. */
    bool decodeText(SIPMessage& message, const std::string& text, const char** reason = nullptr)
    {
        return message.decode((const uint8_t*)text.data(), (uint32_t)text.length(), reason);
    }
} // namespace

TEST_CASE("ISSI SIP messages decode and re-encode the documented examples", "[p25][issi][sip]")
{
    SECTION("CACC Serving Registration REGISTER") {
        SIPMessage message;
        REQUIRE(decodeText(message, CACC_REGISTER));
        REQUIRE(message.isRequest());
        REQUIRE(message.getMethod() == "REGISTER");
        REQUIRE(message.getRequestUri() == "sip:02.002.00002.p25dr");
        REQUIRE(message.headers().size() == 10U);
        REQUIRE(*message.getHeader("Call-ID") == "1-5498@192.168.0.1");
        REQUIRE(*message.getHeader("CSeq") == "1 REGISTER");
        REQUIRE(*message.getHeader("Expires") == "86400");
        REQUIRE(*message.getHeader("Accept") == "application/sdp;level=1, application/x-tia-p25-issi");
        REQUIRE(message.getHeader("Content-Length") == nullptr);
        REQUIRE(message.getBody() == "r-presence:1\r\n");

        std::string encoded;
        REQUIRE(message.encode(encoded));
        REQUIRE(encoded == CACC_REGISTER);
    }

    SECTION("BACA-B capability poll OPTIONS") {
        SIPMessage message;
        REQUIRE(decodeText(message, BACA_OPTIONS));
        REQUIRE(message.getMethod() == "OPTIONS");
        REQUIRE(message.getRequestUri() == "sip:TIA-P25-RFSSCapability@11.111.99999.p25dr;user=TIA-P25-RFSS");
        REQUIRE(*message.getHeader("Allow") == "ACK,BYE,CANCEL,INVITE,REGISTER,MESSAGE,OPTIONS");
        REQUIRE(message.getBody().empty());

        std::string encoded;
        REQUIRE(message.encode(encoded));
        REQUIRE(encoded == BACA_OPTIONS);
    }

    SECTION("a response built in code matches the CACC 200 OK head") {
        SIPMessage message = SIPMessage::response(200U, "OK");
        message.addHeader("Via", "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK89a7");
        message.addHeader("From", "<sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c19844");
        message.addHeader("To", "<sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c65498");
        message.addHeader("Call-ID", "1-5498@192.168.0.1");
        message.addHeader("CSeq", "1 REGISTER");

        std::string encoded;
        REQUIRE(message.encode(encoded));
        REQUIRE(encoded ==
            "SIP/2.0 200 OK\r\n"
            "Via: SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK89a7\r\n"
            "From: <sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c19844\r\n"
            "To: <sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c65498\r\n"
            "Call-ID: 1-5498@192.168.0.1\r\n"
            "CSeq: 1 REGISTER\r\n"
            "Content-Length: 0\r\n"
            "\r\n");

        SIPMessage decoded;
        REQUIRE(decodeText(decoded, encoded));
        REQUIRE_FALSE(decoded.isRequest());
        REQUIRE(decoded.getStatusCode() == 200U);
        REQUIRE(decoded.getReasonPhrase() == "OK");
    }
}

TEST_CASE("ISSI SIP messages accept the RFC 3261 header forms", "[p25][issi][sip]")
{
    SECTION("compact and differently cased names are stored in long form") {
        const std::string text =
            "BYE sip:00002002000011@p25dr;user=TIA-P25-SU SIP/2.0\r\n"
            "v: SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK1\r\n"
            "f: <sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=1\r\n"
            "T: <sip:00002002000012@p25dr;user=TIA-P25-SU>;tag=2\r\n"
            "i: abc@p25dr\r\n"
            "cseq: 2 BYE\r\n"
            "MAX-FORWARDS : 70\r\n"
            "X-Vendor: kept\r\n"
            "l: 0\r\n"
            "\r\n";

        SIPMessage message;
        REQUIRE(decodeText(message, text));
        REQUIRE(message.headers()[0U].name == "Via");
        REQUIRE(message.headers()[1U].name == "From");
        REQUIRE(message.headers()[2U].name == "To");
        REQUIRE(message.headers()[3U].name == "Call-ID");
        REQUIRE(message.headers()[4U].name == "CSeq");
        REQUIRE(message.headers()[5U].name == "Max-Forwards");
        REQUIRE(message.headers()[6U].name == "X-Vendor");
        REQUIRE(*message.getHeader("i") == "abc@p25dr");
        REQUIRE(*message.getHeader("Max-Forwards") == "70");

        std::string encoded;
        REQUIRE(message.encode(encoded));
        REQUIRE(encoded.find("Via: SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK1\r\n") != std::string::npos);
        REQUIRE(encoded.find("Call-ID: abc@p25dr\r\n") != std::string::npos);
    }

    SECTION("bare LF endings, folded lines and leading empty lines") {
        const std::string text =
            "\r\n\n"
            "ACK sip:00002002000011@p25dr;user=TIA-P25-SU SIP/2.0\n"
            "Via: SIP/2.0/UDP 01.001.00001.p25dr\n"
            "  ;branch=z9hG4bK2\n"
            "CSeq: 1 ACK\n"
            "\n";

        SIPMessage message;
        REQUIRE(decodeText(message, text));
        REQUIRE(message.getMethod() == "ACK");
        REQUIRE(*message.getHeader("Via") == "SIP/2.0/UDP 01.001.00001.p25dr ;branch=z9hG4bK2");
        REQUIRE(message.getBody().empty());
    }

    SECTION("list headers are split outside quotes and angle brackets") {
        const std::string text =
            "INVITE sip:000020020064@p25dr;user=TIA-P25-SG SIP/2.0\r\n"
            "Via: SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK3, SIP/2.0/UDP 02.002.00002.p25dr;branch=z9hG4bK4\r\n"
            "Route: <sip:TIA-P25-Groupcall@02.002.00002.p25dr;lr>,\"a, b\" <sip:x,y@p25dr>\r\n"
            "Route: <sip:TIA-P25-U2Uorig@03.003.00003.p25dr;lr>\r\n"
            "Accept: application/sdp;level=1, application/x-tia-p25-issi\r\n"
            "\r\n";

        SIPMessage message;
        REQUIRE(decodeText(message, text));

        std::vector<std::string> via = message.getHeaders("Via");
        REQUIRE(via.size() == 2U);
        REQUIRE(via[1U] == "SIP/2.0/UDP 02.002.00002.p25dr;branch=z9hG4bK4");

        std::vector<std::string> route = message.getHeaders("Route");
        REQUIRE(route.size() == 3U);
        REQUIRE(route[0U] == "<sip:TIA-P25-Groupcall@02.002.00002.p25dr;lr>");
        REQUIRE(route[1U] == "\"a, b\" <sip:x,y@p25dr>");
        REQUIRE(route[2U] == "<sip:TIA-P25-U2Uorig@03.003.00003.p25dr;lr>");

        // Accept is not a list header here; it is kept whole
        REQUIRE(message.getHeaders("Accept").size() == 1U);
    }

    SECTION("Content-Length bounds the body and its absence takes the rest of the datagram") {
        const std::string head = "MESSAGE sip:00002002000011@p25dr;user=TIA-P25-SD-SU SIP/2.0\r\nCSeq: 1 MESSAGE\r\n";

        SIPMessage message;
        REQUIRE(decodeText(message, head + "Content-Length: 3\r\n\r\nabcdef"));
        REQUIRE(message.getBody() == "abc");

        REQUIRE(decodeText(message, head + "\r\nabcdef"));
        REQUIRE(message.getBody() == "abcdef");

        REQUIRE(decodeText(message, head + "Content-Length: 3\r\nl: 3\r\n\r\nabc"));
        REQUIRE(message.getBody() == "abc");

        std::string withNul = head + "Content-Length: 3\r\n\r\n";
        withNul += std::string("a\0b", 3U);
        REQUIRE(decodeText(message, withNul));
        REQUIRE(message.getBody() == std::string("a\0b", 3U));
    }

    SECTION("a status line may omit its reason phrase") {
        SIPMessage message;
        REQUIRE(decodeText(message, "SIP/2.0 183\r\nCSeq: 1 REGISTER\r\n\r\n"));
        REQUIRE(message.getStatusCode() == 183U);
        REQUIRE(message.getReasonPhrase().empty());

        REQUIRE(decodeText(message, "SIP/2.0 699 Multi word reason\r\n\r\n"));
        REQUIRE(message.getStatusCode() == 699U);
        REQUIRE(message.getReasonPhrase() == "Multi word reason");
    }
}

TEST_CASE("ISSI SIP messages refuse malformed input and unsafe output", "[p25][issi][sip]")
{
    SECTION("malformed datagrams are refused and leave the instance unchanged") {
        const char* const malformed[] = {
            "",
            "\r\n\r\n",
            "REGISTER sip:02.002.00002.p25dr SIP/2.0\r\nCSeq: 1 REGISTER\r\n",       // no empty line
            "REGISTER sip:02.002.00002.p25dr SIP/3.0\r\n\r\n",
            "REGISTER  sip:02.002.00002.p25dr SIP/2.0\r\n\r\n",
            "REGISTER sip:02.002.00002.p25dr\r\n\r\n",
            "REG(ISTER sip:02.002.00002.p25dr SIP/2.0\r\n\r\n",
            "SIP/2.0 99 Too low\r\n\r\n",
            "SIP/2.0 700 Too high\r\n\r\n",
            "SIP/2.0 2OO OK\r\n\r\n",
            "SIP/2.0 2000 OK\r\n\r\n",
            " REGISTER sip:02.002.00002.p25dr SIP/2.0\r\n\r\n",
            "BYE sip:a@p25dr SIP/2.0\r\nNo colon here\r\n\r\n",
            "BYE sip:a@p25dr SIP/2.0\r\nBad Name: x\r\n\r\n",
            "BYE sip:a@p25dr SIP/2.0\r\n: x\r\n\r\n",
            "BYE sip:a@p25dr SIP/2.0\r\nCSeq: 1\rBYE\r\n\r\n",
            "BYE sip:a@p25dr SIP/2.0\r\nContent-Length: 4\r\n\r\nabc",
            "BYE sip:a@p25dr SIP/2.0\r\nContent-Length: 3\r\nContent-Length: 2\r\n\r\nabc",
            "BYE sip:a@p25dr SIP/2.0\r\nContent-Length: -1\r\n\r\n",
            "BYE sip:a@p25dr SIP/2.0\r\nContent-Length: 12345678901\r\n\r\n",
            "BYE sip:a@p25dr SIP/2.0\r\nContent-Length:\r\n\r\n",
            "BYE sip:a@p25dr SIP/2.0\r\nVia: a,,b\r\n\r\n",
            "BYE sip:a@p25dr SIP/2.0\r\nVia:\r\n\r\n",
            "BYE sip:a@p25dr SIP/2.0\r\nRoute: <sip:a@p25dr\r\n\r\n",
            "BYE sip:a@p25dr SIP/2.0\r\nRoute: \"open <sip:a@p25dr>\r\n\r\n"
        };

        SIPMessage original = SIPMessage::request("OPTIONS", "sip:p25dr");
        original.addHeader("CSeq", "9 OPTIONS");

        for (const char* text : malformed) {
            INFO(text);
            SIPMessage message = original;
            const char* reason = nullptr;
            REQUIRE_FALSE(decodeText(message, text, &reason));
            REQUIRE((::strlen(text) == 0U || reason != nullptr));
            REQUIRE(message.getMethod() == "OPTIONS");
            REQUIRE(*message.getHeader("CSeq") == "9 OPTIONS");
        }

        SIPMessage message;
        REQUIRE_FALSE(message.decode(nullptr, 10U));
    }

    SECTION("a continuation line before any header is refused") {
        SIPMessage message;
        REQUIRE_FALSE(decodeText(message, "BYE sip:a@p25dr SIP/2.0\r\n folded\r\n\r\n"));
    }

    SECTION("the length and header line bounds hold at and past their limits") {
        const std::string startLine = "BYE sip:a@p25dr SIP/2.0\r\n";

        std::string atLimit = startLine;
        for (uint32_t i = 0U; i < ISSI_SIP_MAX_HEADER_LINES; i++)
            atLimit += "X-H: 1\r\n";

        SIPMessage message;
        REQUIRE(decodeText(message, atLimit + "\r\n"));
        REQUIRE(message.headers().size() == ISSI_SIP_MAX_HEADER_LINES);
        REQUIRE_FALSE(decodeText(message, atLimit + "X-H: 1\r\n\r\n"));

        std::string head = startLine + "\r\n";
        std::string full = head + std::string(ISSI_SIP_MAX_MESSAGE_LENGTH - head.length(), 'b');
        REQUIRE(decodeText(message, full));
        REQUIRE(message.getBody().length() == ISSI_SIP_MAX_MESSAGE_LENGTH - head.length());
        REQUIRE_FALSE(decodeText(message, full + "b"));

        SIPMessage large = SIPMessage::request("BYE", "sip:a@p25dr");
        large.setBody(std::string(ISSI_SIP_MAX_MESSAGE_LENGTH, 'b'));
        std::string encoded = "unchanged";
        REQUIRE_FALSE(large.encode(encoded));
        REQUIRE(encoded == "unchanged");
    }

    SECTION("encoding refuses any field that would inject a line") {
        std::string encoded = "unchanged";

        SIPMessage header = SIPMessage::request("BYE", "sip:a@p25dr");
        header.addHeader("Subject", "x\r\nVia: injected");
        REQUIRE_FALSE(header.encode(encoded));

        SIPMessage name = SIPMessage::request("BYE", "sip:a@p25dr");
        name.addHeader("Bad Name", "x");
        REQUIRE_FALSE(name.encode(encoded));

        REQUIRE_FALSE(SIPMessage::request("BYE", "sip:a@p25dr SIP/2.0\r\nX").encode(encoded));
        REQUIRE_FALSE(SIPMessage::request("BYE", "sip:a @p25dr").encode(encoded));
        REQUIRE_FALSE(SIPMessage::request("BYE", "").encode(encoded));
        REQUIRE_FALSE(SIPMessage::request("B YE", "sip:a@p25dr").encode(encoded));
        REQUIRE_FALSE(SIPMessage::response(200U, "OK\r\nVia: injected").encode(encoded));
        REQUIRE_FALSE(SIPMessage::response(99U, "Low").encode(encoded));
        REQUIRE_FALSE(SIPMessage::response(700U, "High").encode(encoded));
        REQUIRE(encoded == "unchanged");
    }

    SECTION("a stated Content-Length is replaced by the body length") {
        SIPMessage message = SIPMessage::request("MESSAGE", "sip:a@p25dr");
        message.addHeader("Content-Length", "999");
        message.addHeader("l", "998");
        message.setBody("abc");

        std::string encoded;
        REQUIRE(message.encode(encoded));
        REQUIRE(encoded == "MESSAGE sip:a@p25dr SIP/2.0\r\nContent-Length: 3\r\n\r\nabc");
    }

    SECTION("headers can be removed in any name form") {
        SIPMessage message = SIPMessage::request("BYE", "sip:a@p25dr");
        message.addHeader("Via", "one");
        message.addHeader("v", "two");
        message.addHeader("CSeq", "1 BYE");
        REQUIRE(message.getHeaders("VIA").size() == 2U);

        message.removeHeaders("v");
        REQUIRE(message.getHeader("Via") == nullptr);
        REQUIRE(message.headers().size() == 1U);
    }
}
