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
#include "common/p25/issi/SIPHeaderFields.h"
#include "common/p25/issi/SIPMessage.h"

#include <catch2/catch_test_macros.hpp>

#include <cctype>
#include <string>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// Known answers are header values written in the TIA-102.BACA-B, TIA-102.BACA-B-2 and TIA-102.CACC examples.

TEST_CASE("ISSI CSeq values decode and encode", "[p25][issi][sip]")
{
    SECTION("documented values") {
        SIPCSeq cseq;
        REQUIRE(cseq.decode("1 REGISTER"));
        REQUIRE(cseq.getNumber() == 1U);
        REQUIRE(cseq.getMethod() == "REGISTER");

        REQUIRE(cseq.decode("  42 \t OPTIONS "));
        REQUIRE(cseq.getNumber() == 42U);

        std::string text;
        REQUIRE(cseq.encode(text));
        REQUIRE(text == "42 OPTIONS");
    }

    SECTION("the sequence number stays below 2^31") {
        SIPCSeq cseq;
        REQUIRE(cseq.decode("2147483647 BYE"));
        REQUIRE(cseq.getNumber() == 0x7FFFFFFFU);
        REQUIRE_FALSE(cseq.decode("2147483648 BYE"));
        REQUIRE(cseq.getNumber() == 0x7FFFFFFFU);

        std::string text = "unchanged";
        REQUIRE_FALSE(SIPCSeq::make(0x80000000U, "BYE").encode(text));
        REQUIRE_FALSE(SIPCSeq::make(1U, "B YE").encode(text));
        REQUIRE_FALSE(SIPCSeq::make(1U, "").encode(text));
        REQUIRE(text == "unchanged");
    }

    SECTION("malformed values are refused") {
        const char* const malformed[] = { "", "1", "REGISTER", "x REGISTER", "-1 BYE", "1 BYE extra", "1 B(YE",
            "12345678901 BYE" };
        for (const char* text : malformed) {
            INFO(text);
            SIPCSeq cseq;
            REQUIRE_FALSE(cseq.decode(text));
        }
    }
}

TEST_CASE("ISSI Via elements decode and encode per TIA-102.BACA-B 3.5.17", "[p25][issi][sip]")
{
    SECTION("documented elements") {
        SIPVia via;
        REQUIRE(via.decode("SIP/2.0/UDP 34.563.00001.p25dr;branch=z9hG4bK7a83e5750418bce23d5106b4c06cc632.2"));
        REQUIRE(via.getDomain() == ISSIDomain::rfss(0x00001U, 0x563U, 0x34U));
        REQUIRE(via.getBranch() == "z9hG4bK7a83e5750418bce23d5106b4c06cc632.2");

        REQUIRE(via.decode("SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK89a7"));
        std::string text;
        REQUIRE(via.encode(text));
        REQUIRE(text == "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK89a7");

        REQUIRE(SIPVia::make(ISSIDomain::rfss(0x004F0U, 0x876U, 0x3FU), "z9hG4bK23.4").encode(text));
        REQUIRE(text == "SIP/2.0/UDP 3F.876.004F0.p25dr;branch=z9hG4bK23.4");
    }

    SECTION("case, white space and other parameters are tolerated") {
        SIPVia via;
        REQUIRE(via.decode("sip/2.0/udp   02.ad5.00002.P25DR ; received=192.0.2.1 ; BRANCH=z9hG4bKx"));
        REQUIRE(via.getDomain().getSysId() == 0xAD5U);
        REQUIRE(via.getBranch() == "z9hG4bKx");
    }

    SECTION("anything outside the ISSI form is refused") {
        const char* const malformed[] = {
            "",
            "SIP/2.0/UDP 01.001.00001.p25dr",                                   // no branch
            "SIP/2.0/UDP 01.001.00001.p25dr;branch=1234",                       // no magic cookie
            "SIP/2.0/UDP 01.001.00001.p25dr;branch=Z9HG4BK1",                   // the cookie is case-sensitive
            "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK1;branch=z9hG4bK2",
            "SIP/2.0/UDP 01.001.00001.p25dr;branch=",
            "SIP/2.0/TCP 01.001.00001.p25dr;branch=z9hG4bK1",
            "SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK1",
            "SIP/2.0/UDP 01.001.00001.p25dr:5060;branch=z9hG4bK1",
            "SIP/2.0/UDP 01.001.00001.p25dr;;branch=z9hG4bK1",
            "SIP/2.0/UDP;branch=z9hG4bK1"
        };

        const SIPVia original = SIPVia::make(ISSIDomain::rfss(0x00001U, 0x001U, 0x01U), "z9hG4bK1");
        for (const char* text : malformed) {
            INFO(text);
            SIPVia via = original;
            REQUIRE_FALSE(via.decode(text));
            REQUIRE(via.getBranch() == "z9hG4bK1");
        }

        std::string text = "unchanged";
        REQUIRE_FALSE(SIPVia::make(ISSIDomain::rfss(0x00001U, 0x001U, 0x01U), "abc").encode(text));
        REQUIRE_FALSE(SIPVia::make(ISSIDomain::rfss(0x00001U, 0x001U, 0xFFU), "z9hG4bK1").encode(text));
        REQUIRE(text == "unchanged");
    }
}

TEST_CASE("ISSI name-addr elements decode and encode", "[p25][issi][sip]")
{
    SECTION("From, To, Contact and Route of the CACC and BACA-B examples") {
        SIPNameAddr from;
        REQUIRE(from.decode("<sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c19844"));
        REQUIRE(from.getUri() == ISSIUri::su(0x00002U, 0x002U, 0x11U, ISSIDomain(), UserType::SU));
        REQUIRE(from.getTag() == "a2c19844");

        std::string text;
        REQUIRE(from.encode(text));
        REQUIRE(text == "<sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c19844");

        SIPNameAddr to;
        REQUIRE(to.decode("<sip:TIA-P25-RFSSCapability@11.111.99999.p25dr;user=TIA-P25-RFSS>"));
        REQUIRE(to.getUri().getRadical() == RadicalType::RFSS_CAPABILITY);
        REQUIRE(to.getTag().empty());

        SIPNameAddr route;
        REQUIRE(route.decode("<sip:TIA-P25-Groupcall@02.002.00002.p25dr;lr>"));
        REQUIRE(route.getUri().getLooseRoute());
        REQUIRE(route.encode(text));
        REQUIRE(text == "<sip:TIA-P25-Groupcall@02.002.00002.p25dr;lr>");

        REQUIRE(SIPNameAddr::make(ISSIUri::sg(0x00002U, 0x002U, 0x64U, ISSIDomain::rfss(0x00002U, 0x002U, 0x02U),
            UserType::SG), "").encode(text));
        REQUIRE(text == "<sip:000020020064@02.002.00002.p25dr;user=TIA-P25-SG>");
    }

    SECTION("display names and other parameters are skipped") {
        SIPNameAddr nameAddr;
        REQUIRE(nameAddr.decode("\"Unit 17, Dispatch\" <sip:00002002000011@p25dr;user=TIA-P25-SU> ; expires=60 ;TAG=Ab1"));
        REQUIRE(nameAddr.getTag() == "Ab1");
        REQUIRE(nameAddr.decode("Dispatch Console <sip:00002002000011@p25dr;user=TIA-P25-SU>"));
        REQUIRE(nameAddr.getTag().empty());
    }

    SECTION("anything outside the ISSI form is refused") {
        const char* const malformed[] = {
            "",
            "*",
            "sip:00002002000011@p25dr;user=TIA-P25-SU;tag=1",                      // addr-spec without brackets
            "<sip:00002002000011@p25dr;user=TIA-P25-SU",
            "<sip:00002002000011@example.com>",
            "<sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=1;tag=2",
            "<sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=",
            "<sip:00002002000011@p25dr;user=TIA-P25-SU>tag=1",
            "<sip:00002002000011@p25dr;user=TIA-P25-SU>;;tag=1",
            "\"open <sip:00002002000011@p25dr;user=TIA-P25-SU>",
            "Bad(name) <sip:00002002000011@p25dr;user=TIA-P25-SU>"
        };

        for (const char* text : malformed) {
            INFO(text);
            SIPNameAddr nameAddr = SIPNameAddr::make(ISSIUri(), "kept");
            REQUIRE_FALSE(nameAddr.decode(text));
            REQUIRE(nameAddr.getTag() == "kept");
        }

        std::string text = "unchanged";
        REQUIRE_FALSE(SIPNameAddr::make(ISSIUri(), "bad tag").encode(text));
        REQUIRE_FALSE(SIPNameAddr::make(ISSIUri::su(0x100000U, 0x002U, 0x11U, ISSIDomain(), UserType::SU), "1").encode(text));
        REQUIRE(text == "unchanged");
    }
}

TEST_CASE("ISSI Warning elements decode and encode per TIA-102.BACA-B-2 3.5.18", "[p25][issi][sip]")
{
    SECTION("the B-2 example") {
        const std::string example = "399 5E.7AC.003A1.p25dr \"TIA-P25-ISSI-28: Colliding Call: CalledHome\"";

        SIPWarning warning;
        REQUIRE(warning.decode(example));
        REQUIRE(warning.getDomain() == ISSIDomain::rfss(0x003A1U, 0x7ACU, 0x5EU));
        REQUIRE(warning.getConditionCode() == 0x28U);
        REQUIRE(warning.getConditionText() == "Colliding Call");
        REQUIRE(warning.getRole() == WarningRole::CALLED_HOME);

        std::string text;
        REQUIRE(warning.encode(text));
        REQUIRE(text == example);
    }

    SECTION("text and role are each optional") {
        SIPWarning warning;
        REQUIRE(warning.decode("399 01.001.00001.p25dr \"TIA-P25-ISSI-0A\""));
        REQUIRE(warning.getConditionCode() == 0x0AU);
        REQUIRE(warning.getConditionText().empty());
        REQUIRE(warning.getRole() == WarningRole::NONE);

        REQUIRE(warning.decode("399 01.001.00001.p25dr \"TIA-P25-ISSI-0a: Serving\""));
        REQUIRE(warning.getConditionText().empty());
        REQUIRE(warning.getRole() == WarningRole::SERVING);

        REQUIRE(warning.decode("399 01.001.00001.p25dr \"tia-p25-issi-FF:No Resources\""));
        REQUIRE(warning.getConditionCode() == 0xFFU);
        REQUIRE(warning.getConditionText() == "No Resources");
        REQUIRE(warning.getRole() == WarningRole::NONE);

        std::string text;
        REQUIRE(SIPWarning::make(ISSIDomain::rfss(0x00001U, 0x001U, 0x01U), 0x0AU, "", WarningRole::FNE_SERV).encode(text));
        REQUIRE(text == "399 01.001.00001.p25dr \"TIA-P25-ISSI-0A: FNEserv\"");
    }

    SECTION("every role name is read in any case") {
        const char* const names[] = { "Home", "Serving", "CalledHome", "CalledServ", "CallingHome", "CallingServ",
            "GroupHome", "GroupServ", "FNEhome", "FNEserv", "Listening", "Unknown" };
        const WarningRole::E roles[] = { WarningRole::HOME, WarningRole::SERVING, WarningRole::CALLED_HOME,
            WarningRole::CALLED_SERV, WarningRole::CALLING_HOME, WarningRole::CALLING_SERV, WarningRole::GROUP_HOME,
            WarningRole::GROUP_SERV, WarningRole::FNE_HOME, WarningRole::FNE_SERV, WarningRole::LISTENING,
            WarningRole::UNKNOWN };

        for (uint32_t i = 0U; i < 12U; i++) {
            INFO(names[i]);
            SIPWarning warning;
            std::string upper = names[i];
            for (char& c : upper)
                c = (char)::toupper((unsigned char)c);

            REQUIRE(warning.decode(std::string("399 01.001.00001.p25dr \"TIA-P25-ISSI-01: Text: ") + upper + "\""));
            REQUIRE(warning.getRole() == roles[i]);

            std::string text;
            REQUIRE(warning.encode(text));
            REQUIRE(text == std::string("399 01.001.00001.p25dr \"TIA-P25-ISSI-01: Text: ") + names[i] + "\"");
        }
    }

    SECTION("a message splits several Warning elements") {
        const std::string datagram =
            "SIP/2.0 486 Busy Here\r\n"
            "Warning: 399 01.001.00001.p25dr \"TIA-P25-ISSI-28: Colliding Call, again: Home\", "
            "399 02.002.00002.p25dr \"TIA-P25-ISSI-29\"\r\n"
            "\r\n";

        SIPMessage message;
        REQUIRE(message.decode((const uint8_t*)datagram.data(), (uint32_t)datagram.length()));

        std::vector<std::string> warnings = message.getHeaders("Warning");
        REQUIRE(warnings.size() == 2U);

        SIPWarning first;
        REQUIRE(first.decode(warnings[0U]));
        REQUIRE(first.getConditionText() == "Colliding Call, again");
        SIPWarning second;
        REQUIRE(second.decode(warnings[1U]));
        REQUIRE(second.getConditionCode() == 0x29U);
    }

    SECTION("anything that is not an ISSI condition is refused") {
        const char* const malformed[] = {
            "",
            "301 01.001.00001.p25dr \"TIA-P25-ISSI-28\"",                       // not the 399 code
            "399 isgw.example.com \"TIA-P25-ISSI-28\"",
            "399 001.00001.p25dr \"TIA-P25-ISSI-28\"",                          // a system-name, not an rfss-name
            "399 01.001.00001.p25dr TIA-P25-ISSI-28",
            "399 01.001.00001.p25dr \"TIA-P25-ISSI-28",
            "399 01.001.00001.p25dr \"Some other warning\"",
            "399 01.001.00001.p25dr \"TIA-P25-ISSI-2\"",
            "399 01.001.00001.p25dr \"TIA-P25-ISSI-2G\"",
            "399 01.001.00001.p25dr \"TIA-P25-ISSI-281\"",
            "399 01.001.00001.p25dr \"TIA-P25-ISSI-28:\"",
            "399 01.001.00001.p25dr \"TIA-P25-ISSI-28: Text: NotARole\"",
            "399 01.001.00001.p25dr \"TIA-P25-ISSI-28: a: b: Home\"",
            "399 01.001.00001.p25dr \"TIA-P25-ISSI-28: say \\\"hi\\\"\"",
            "3990 01.001.00001.p25dr \"TIA-P25-ISSI-28\""
        };

        const SIPWarning original = SIPWarning::make(ISSIDomain::rfss(0x00001U, 0x001U, 0x01U), 0x11U, "kept", WarningRole::HOME);
        for (const char* text : malformed) {
            INFO(text);
            SIPWarning warning = original;
            REQUIRE_FALSE(warning.decode(text));
            REQUIRE(warning.getConditionText() == "kept");
        }
    }

    SECTION("encoding refuses text that would read back differently") {
        const ISSIDomain domain = ISSIDomain::rfss(0x00001U, 0x001U, 0x01U);
        std::string text = "unchanged";

        REQUIRE_FALSE(SIPWarning::make(domain, 0x28U, "a: b", WarningRole::NONE).encode(text));
        REQUIRE_FALSE(SIPWarning::make(domain, 0x28U, "say \"hi\"", WarningRole::NONE).encode(text));
        REQUIRE_FALSE(SIPWarning::make(domain, 0x28U, "back\\slash", WarningRole::NONE).encode(text));
        REQUIRE_FALSE(SIPWarning::make(domain, 0x28U, " padded", WarningRole::NONE).encode(text));
        REQUIRE_FALSE(SIPWarning::make(domain, 0x28U, "line\r\nbreak", WarningRole::NONE).encode(text));
        REQUIRE_FALSE(SIPWarning::make(domain, 0x28U, "Home", WarningRole::NONE).encode(text));
        REQUIRE_FALSE(SIPWarning::make(domain, 0x28U, "", (WarningRole::E)99U).encode(text));
        REQUIRE_FALSE(SIPWarning::make(ISSIDomain::system(0x00001U, 0x001U), 0x28U, "", WarningRole::NONE).encode(text));
        REQUIRE(text == "unchanged");
    }
}

TEST_CASE("ISSI Priority values decode and encode per TIA-102.BACA-B 3.5.13", "[p25][issi][sip]")
{
    SECTION("documented values") {
        SIPPriority priority;
        REQUIRE(priority.decode("8;a"));
        REQUIRE(priority.getValue() == 8U);
        REQUIRE_FALSE(priority.getEmergency());

        REQUIRE(priority.decode("3;e"));
        REQUIRE(priority.getValue() == 3U);
        REQUIRE(priority.getEmergency());

        std::string text;
        REQUIRE(priority.encode(text));
        REQUIRE(text == "3;e");
        REQUIRE(SIPPriority::make(10U, false).encode(text));
        REQUIRE(text == "10;a");
    }

    SECTION("bounds and the RFC 3261 names") {
        SIPPriority priority;
        REQUIRE(priority.decode("1;A"));
        REQUIRE(priority.decode("999999999;E"));
        REQUIRE(priority.getValue() == ISSI_SIP_PRIORITY_MAX);

        const char* const malformed[] = { "", "0;a", "1000000000;a", "emergency", "urgent", "normal", "non-urgent",
            "8", "8;", "8;x", "8;ae", ";a", "-1;a", "8 ;a" };
        for (const char* text : malformed) {
            INFO(text);
            SIPPriority kept = SIPPriority::make(5U, true);
            REQUIRE_FALSE(kept.decode(text));
            REQUIRE(kept.getValue() == 5U);
        }

        std::string text = "unchanged";
        REQUIRE_FALSE(SIPPriority::make(0U, false).encode(text));
        REQUIRE_FALSE(SIPPriority::make(ISSI_SIP_PRIORITY_MAX + 1U, true).encode(text));
        REQUIRE(text == "unchanged");
    }
}
