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
#include "common/p25/issi/ISSIRegister.h"
#include "common/p25/issi/SIPMessage.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// REGISTER rules are TIA-102.BACA-B 5.2, Tables 41 and 42, and the TIA-102.BACA-B-2 5.5 general requirements;
// condition codes are TIA-102.BACA-B-2 Table 24. The vectors are TIA-102.CACC messages. Where this gateway must
// write a message differently, the test says so: its Allow adds OPTIONS (TIA-102.BACA-B 3.5.2), a request body
// carries its Content-Type (RFC 3261 20.15), and Content-Length is computed, since the CACC values are not all
// right.

namespace
{
    // TIA-102.CACC SU registration, presence confirmed; F1 sends its body with no Content-Type
    const char CACC_REGISTER[] =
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

    // TIA-102.CACC SU serving deregistration
    const char CACC_DEREGISTER[] =
        "REGISTER sip:02.002.00002.p25dr SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK89a7\r\n"
        "Max-Forwards: 70\r\n"
        "From: <sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c36599\r\n"
        "To: <sip:00002002000011@p25dr;user=TIA-P25-SU>\r\n"
        "Call-ID: 1-5530@192.168.0.1\r\n"
        "CSeq: 1 REGISTER\r\n"
        "Contact: <sip:00002002000011@01.001.00001.p25dr;user=TIA-P25-SU>\r\n"
        "Expires: 0\r\n"
        "Allow: ACK, BYE, CANCEL, INVITE, REGISTER\r\n"
        "Accept: application/sdp;level=1, application/x-tia-p25-issi\r\n"
        "Content-Length: 0\r\n"
        "\r\n";

    // TIA-102.CACC SU Home Query with r-force set
    const char CACC_QUERY[] =
        "REGISTER sip:02.002.00002.p25dr SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK89a7\r\n"
        "Max-Forwards: 70\r\n"
        "From: <sip:00001001000011@p25dr;user=TIA-P25-SU>;tag=a2c19844\r\n"
        "To: <sip:00001001000011@p25dr;user=TIA-P25-SU>\r\n"
        "Call-ID: 1-5534@192.168.0.1\r\n"
        "CSeq: 1 REGISTER\r\n"
        "Allow: ACK, BYE, CANCEL, INVITE, REGISTER\r\n"
        "Accept: application/sdp;level=1, application/x-tia-p25-issi\r\n"
        "Content-Disposition: session; handling=required\r\n"
        "Content-Type: application/x-tia-p25-issi\r\n"
        "Content-Length: 11\r\n"
        "\r\n"
        "r-force:1\r\n";

    // TIA-102.CACC SU registration refused by the home
    const char CACC_FORBIDDEN[] =
        "SIP/2.0 403 Forbidden\r\n"
        "Via: SIP/2.0/UDP 01.ad5.00001.p25dr;branch=z9hG4bK89a7\r\n"
        "From: <sip:00001ad5000011@p25dr;user=TIA-P25-SU>;tag=a2c68149\r\n"
        "To: <sip:00001ad5000011@p25dr;user=TIA-P25-SU>;tag=a2c65468\r\n"
        "Call-ID: 1-5775@192.168.0.1\r\n"
        "CSeq: 1 REGISTER\r\n"
        "Allow: ACK, BYE, CANCEL, INVITE, REGISTER\r\n"
        "Warning: 399 01.ad5.00001.p25dr \"TIA-P25-ISSI-18: SU not authorized\"\r\n"
        "Content-Length: 0\r\n"
        "\r\n";

    const char CACC_ALLOW[] = "Allow: ACK, BYE, CANCEL, INVITE, REGISTER\r\n";

    /* Decodes a message. */
    SIPMessage decode(const std::string& text)
    {
        SIPMessage message;
        REQUIRE(message.decode((const uint8_t*)text.data(), (uint32_t)text.length()));
        return message;
    }

    /* Encodes a message. */
    std::string encoded(const SIPMessage& message)
    {
        std::string text;
        REQUIRE(message.encode(text));
        return text;
    }

    /* Replaces the one occurrence of a text. */
    std::string replaced(const std::string& text, const std::string& from, const std::string& to)
    {
        size_t at = text.find(from);
        REQUIRE(at != std::string::npos);
        REQUIRE(text.find(from, at + 1U) == std::string::npos);
        return text.substr(0U, at) + to + text.substr(at + from.length());
    }

    /* Writes a CACC message as this gateway does: its own Allow. */
    std::string withOwnAllow(const std::string& text)
    {
        return replaced(text, CACC_ALLOW, "Allow: " + std::string(ISSI_SIP_ALLOW) + "\r\n");
    }

    /* Reads a REGISTER, which must decode. */
    ISSIRegister readRegister(const std::string& text)
    {
        ISSIRegister reg;
        uint16_t status = 0U;
        REQUIRE(reg.decode(decode(text), status));
        return reg;
    }

    /* Reads a REGISTER that must be refused, and returns the status to answer with. */
    uint16_t refusal(const SIPMessage& request)
    {
        ISSIRegister reg;
        uint16_t status = 0U;
        const char* reason = nullptr;
        REQUIRE_FALSE(reg.decode(request, status, &reason));
        REQUIRE(reason != nullptr);
        return status;
    }

    /* Copies a message with one header field replaced, or removed when the value is empty. */
    SIPMessage withHeader(const SIPMessage& message, const std::string& name, const std::string& value)
    {
        SIPMessage copy = message.isRequest() ? SIPMessage::request(message.getMethod(), message.getRequestUri()) :
            SIPMessage::response(message.getStatusCode(), message.getReasonPhrase());
        bool written = false;
        for (const SIPMessage::Header& header : message.headers()) {
            if (header.name == SIPMessage::canonicalName(name)) {
                if (!written && !value.empty())
                    copy.addHeader(header.name, value);
                written = true;
                continue;
            }

            copy.addHeader(header.name, header.value);
        }

        if (!written && !value.empty())
            copy.addHeader(name, value);
        copy.setBody(message.getBody());
        return copy;
    }

    const ISSIUri UNIT = ISSIUri::su(0x00002U, 0x002U, 0x000011U, ISSIDomain(), UserType::SU);
    const ISSIDomain HOME = ISSIDomain::rfss(0x00002U, 0x002U, 0x02U);
    const ISSIDomain SERVING = ISSIDomain::rfss(0x00001U, 0x001U, 0x01U);
} // namespace

TEST_CASE("ISSI REGISTER requests are read as their TIA-102.BACA-B 5.2 variant", "[p25][issi][sip]")
{
    SECTION("a Contact and a non-zero Expires make a Register-Register") {
        ISSIRegister reg = readRegister(CACC_REGISTER);
        REQUIRE(reg.getType() == RegisterType::REGISTER);
        REQUIRE(reg.getTarget() == HOME);
        REQUIRE(reg.getObject() == UNIT);
        REQUIRE(reg.getContact() == ISSIUri::su(0x00002U, 0x002U, 0x000011U, SERVING, UserType::SU));
        REQUIRE(reg.getExpires() == 86400U);
        REQUIRE(reg.isSupportedObject());

        // a body with no Content-Type is read as X-TIA-P25-ISSI, as the TIA-102.CACC registrations send it
        REQUIRE(reg.parameters().presence);
        REQUIRE_FALSE(reg.parameters().authentication);
        REQUIRE(reg.parameters().roaming);

        // compact names read the same
        ISSIRegister compact = readRegister(replaced(replaced(CACC_REGISTER, "r-presence:1", "r-p:1"),
            "Content-Length: 14", "Content-Length: 7"));
        REQUIRE(compact.parameters().presence);
    }

    SECTION("a Contact and Expires 0 make a Register-Deregister") {
        ISSIRegister reg = readRegister(CACC_DEREGISTER);
        REQUIRE(reg.getType() == RegisterType::DEREGISTER);
        REQUIRE(reg.getExpires() == 0U);
        REQUIRE(reg.getContact().getDomain() == SERVING);
    }

    SECTION("neither Contact nor Expires make a Register-Query") {
        ISSIRegister reg = readRegister(CACC_QUERY);
        REQUIRE(reg.getType() == RegisterType::QUERY);
        REQUIRE(reg.getTarget() == HOME);
        REQUIRE(reg.getObject() == ISSIUri::su(0x00001U, 0x001U, 0x000011U, ISSIDomain(), UserType::SU));
        REQUIRE(reg.getContact() == ISSIUri());
        REQUIRE(reg.parameters().force);
        REQUIRE_FALSE(reg.parameters().confirm);
    }

    SECTION("groups are read, and objects other than an SU or SG read but are not supported") {
        const std::string group = replaced(replaced(replaced(CACC_DEREGISTER,
            "From: <sip:00002002000011@p25dr;user=TIA-P25-SU>", "From: <sip:000020020011@p25dr;user=TIA-P25-SG>"),
            "To: <sip:00002002000011@p25dr;user=TIA-P25-SU>", "To: <sip:000020020011@p25dr;user=TIA-P25-SG>"),
            "Contact: <sip:00002002000011@01.001.00001.p25dr;user=TIA-P25-SU>",
            "Contact: <sip:000020020011@01.001.00001.p25dr;user=TIA-P25-SG>");
        ISSIRegister reg = readRegister(group);
        REQUIRE(reg.getObject().getRadical() == RadicalType::SGID);
        REQUIRE(reg.isSupportedObject());

        const std::string data = replaced(replaced(replaced(CACC_DEREGISTER,
            "From: <sip:00002002000011@p25dr;user=TIA-P25-SU>", "From: <sip:00002002000011@p25dr;user=TIA-P25-SD-SU>"),
            "To: <sip:00002002000011@p25dr;user=TIA-P25-SU>", "To: <sip:00002002000011@p25dr;user=TIA-P25-SD-SU>"),
            "Contact: <sip:00002002000011@01.001.00001.p25dr;user=TIA-P25-SU>",
            "Contact: <sip:00002002000011@01.001.00001.p25dr;user=TIA-P25-SD-SU>");
        REQUIRE_FALSE(readRegister(data).isSupportedObject());
    }

    SECTION("Expires is read to its 32 bit maximum") {
        ISSIRegister reg = readRegister(replaced(CACC_REGISTER, "Expires: 86400", "Expires: 4294967295"));
        REQUIRE(reg.getExpires() == 0xFFFFFFFFU);
    }
}

TEST_CASE("ISSI REGISTER requests that make no variant are refused with the Annex A status", "[p25][issi][sip]")
{
    const SIPMessage good = decode(CACC_REGISTER);

    SECTION("malformed requests are answered with 400") {
        REQUIRE(refusal(SIPMessage::request("INVITE", "sip:02.002.00002.p25dr")) == 400U);

        SIPMessage request = withHeader(good, "To", "");
        REQUIRE(refusal(request) == 400U);

        // the Request-URI names an RFSS domain alone
        const char* const requestUris[] = { "sip:00002002000011@02.002.00002.p25dr;user=TIA-P25-SU",
            "sip:002.00002.p25dr", "sip:p25dr", "sip:02.002.00002.p25dr junk" };
        for (const char* uri : requestUris) {
            INFO(uri);
            SIPMessage other = SIPMessage::request(ISSI_SIP_REGISTER, uri);
            for (const SIPMessage::Header& header : good.headers())
                other.addHeader(header.name, header.value);
            other.setBody(good.getBody());
            REQUIRE(refusal(other) == 400U);
        }

        const std::vector<std::pair<std::string, std::string>> faults = {
            { "To", "<sip:00002002000011@02.002.00002.p25dr;user=TIA-P25-SU>" },
            { "To", "<sip:TIA-P25-Groupcall@p25dr>" },
            { "From", "<sip:00002002000012@p25dr;user=TIA-P25-SU>;tag=a2c19844" },
            { "From", "<sip:00002002000011@p25dr>;tag=a2c19844" },
            { "Contact", "<sip:00002002000012@01.001.00001.p25dr;user=TIA-P25-SU>" },
            { "Contact", "<sip:00002002000011@p25dr;user=TIA-P25-SU>" },
            { "Contact", "<sip:00002002000011@01.001.00001.p25dr>" },
            { "Contact", "*" },
            { "Expires", "soon" },
            { "Expires", "-1" },
            { "Expires", "4294967296" },
            { "Expires", "00000086400" },
        };
        for (const auto& fault : faults) {
            INFO(fault.first << ": " << fault.second);
            REQUIRE(refusal(withHeader(good, fault.first, fault.second)) == 400U);
        }

        // a Contact or Expires alone, or repeated, makes no variant
        REQUIRE(refusal(withHeader(good, "Contact", "")) == 400U);
        REQUIRE(refusal(withHeader(good, "Expires", "")) == 400U);
        REQUIRE(refusal(withHeader(decode(CACC_QUERY), "Expires", "3600")) == 400U);

        SIPMessage twice = good;
        twice.addHeader("Expires", "86400");
        REQUIRE(refusal(twice) == 400U);
        twice = good;
        twice.addHeader("Contact", "<sip:00002002000011@03.003.00003.p25dr;user=TIA-P25-SU>");
        REQUIRE(refusal(twice) == 400U);
    }

    SECTION("a body of another type is answered with 415, and a bad register parameter with 488") {
        REQUIRE(refusal(withHeader(good, "Content-Type", "application/sdp")) == 415U);

        // the media type is compared without its parameters and in any case
        SIPMessage typed = withHeader(good, "Content-Type", "Application/X-TIA-P25-ISSI;charset=utf-8");
        ISSIRegister reg;
        uint16_t status = 0U;
        REQUIRE(reg.decode(typed, status));

        const char* const bodies[] = { "r-presence:2\r\n", "r-presence:\r\n", "r-presence:true\r\n",
            "r-force:1\r\nr-confirm:1\r\n", "r-vm:3 \r\n", "r-vm:0 0 \r\n", "r-vm:01 \r\n", "r-vm: \r\n",
            "no colon\r\n" };
        for (const char* body : bodies) {
            INFO(body);
            SIPMessage request = good;
            request.setBody(body);
            REQUIRE(refusal(request) == 488U);
        }
    }

    SECTION("a refused request leaves the last one read") {
        ISSIRegister reg;
        uint16_t status = 0U;
        REQUIRE(reg.decode(good, status));
        REQUIRE_FALSE(reg.decode(withHeader(good, "Expires", "0x10"), status));
        REQUIRE(status == 400U);
        REQUIRE(reg.getType() == RegisterType::REGISTER);
        REQUIRE(reg.getExpires() == 86400U);
        REQUIRE(reg.parameters().presence);
    }
}

TEST_CASE("ISSI register parameters follow TIA-102.BACA-B 3.8.4", "[p25][issi][sip]")
{
    SECTION("absent parameters take their defaults, r-roaming being 1") {
        ISSIRegister::RegisterParameters parameters;
        REQUIRE(ISSIRegister::decodeParameters(ISSIParameters(), parameters));
        REQUIRE_FALSE(parameters.force);
        REQUIRE_FALSE(parameters.confirm);
        REQUIRE_FALSE(parameters.presence);
        REQUIRE(parameters.roaming);
        REQUIRE_FALSE(parameters.authentication);
        REQUIRE_FALSE(parameters.emergency);
        REQUIRE(parameters.vocoderModes.empty());
    }

    SECTION("every parameter is read in either form") {
        ISSIParameters body;
        REQUIRE(body.decode("r-c:1\r\nr-p:1\r\nr-r:0\r\nr-a:1\r\nr-e:1\r\nr-vm:1 0 \r\n"));
        ISSIRegister::RegisterParameters parameters;
        REQUIRE(ISSIRegister::decodeParameters(body, parameters));
        REQUIRE(parameters.confirm);
        REQUIRE(parameters.presence);
        REQUIRE_FALSE(parameters.roaming);
        REQUIRE(parameters.authentication);
        REQUIRE(parameters.emergency);
        REQUIRE(parameters.vocoderModes == std::vector<uint8_t>({ 1U, 0U }));

        // the list may omit its trailing space when received
        REQUIRE(body.decode("r-vocodermode:2"));
        REQUIRE(ISSIRegister::decodeParameters(body, parameters));
        REQUIRE(parameters.vocoderModes == std::vector<uint8_t>({ 2U }));
    }

    SECTION("only parameters away from their default are written, the list with its trailing space") {
        ISSIRegister::RegisterParameters parameters;
        ISSIParameters body;
        REQUIRE(ISSIRegister::encodeParameters(parameters, body));
        REQUIRE(body.parameters().empty());

        parameters.presence = true;
        parameters.roaming = false;
        parameters.vocoderModes = { 0U, 2U };
        REQUIRE(ISSIRegister::encodeParameters(parameters, body));
        std::string content;
        REQUIRE(body.encode(content));
        REQUIRE(content == "r-presence:1\r\nr-roaming:0\r\nr-vocodermode:0 2 \r\n");

        ISSIRegister::RegisterParameters read;
        REQUIRE(ISSIRegister::decodeParameters(body, read));
        REQUIRE_FALSE(read.roaming);
        REQUIRE(read.vocoderModes == parameters.vocoderModes);

        parameters.vocoderModes = { 3U };
        ISSIParameters unchanged;
        REQUIRE_FALSE(ISSIRegister::encodeParameters(parameters, unchanged));
        REQUIRE(unchanged.parameters().empty());
    }
}

TEST_CASE("ISSI REGISTER requests are built as TIA-102.BACA-B Table 41 sets them", "[p25][issi][sip]")
{
    const std::string via = "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK89a7";

    SECTION("a Register-Register matches the TIA-102.CACC registration, with its body typed") {
        ISSIRegister::RegisterParameters parameters;
        parameters.presence = true;
        SIPMessage request;
        REQUIRE(ISSIRegister::makeRequest(RegisterType::REGISTER, HOME, UNIT, SERVING, 86400U, via,
            "1-5498@192.168.0.1", "a2c19844", 1U, parameters, request));

        const std::string expected = replaced(withOwnAllow(CACC_REGISTER),
            "Content-Length: 14\r\n", "Content-Disposition: session; handling=required\r\n"
            "Content-Type: application/x-tia-p25-issi\r\nContent-Length: 14\r\n");
        REQUIRE(encoded(request) == expected);
    }

    SECTION("a Register-Deregister matches the TIA-102.CACC deregistration") {
        SIPMessage request;
        REQUIRE(ISSIRegister::makeRequest(RegisterType::DEREGISTER, HOME, UNIT, SERVING, 86400U, via,
            "1-5530@192.168.0.1", "a2c36599", 1U, ISSIRegister::RegisterParameters(), request));
        REQUIRE(encoded(request) == withOwnAllow(CACC_DEREGISTER));
    }

    SECTION("a Register-Query matches the TIA-102.CACC forced Home Query") {
        ISSIRegister::RegisterParameters parameters;
        parameters.force = true;
        SIPMessage request;
        REQUIRE(ISSIRegister::makeRequest(RegisterType::QUERY, HOME,
            ISSIUri::su(0x00001U, 0x001U, 0x000011U, ISSIDomain(), UserType::SU), ISSIDomain(), 0U, via,
            "1-5534@192.168.0.1", "a2c19844", 1U, parameters, request));
        REQUIRE(encoded(request) == withOwnAllow(CACC_QUERY));
    }

    SECTION("requests that break Table 41 are not built") {
        const ISSIRegister::RegisterParameters none;
        SIPMessage request = SIPMessage::request("OPTIONS", "sip:p25dr");
        REQUIRE_FALSE(ISSIRegister::makeRequest(RegisterType::REGISTER, HOME, UNIT, SERVING, 0U, via, "c", "t", 1U,
            none, request));
        REQUIRE_FALSE(ISSIRegister::makeRequest(RegisterType::REGISTER, HOME, UNIT, ISSIDomain(), 60U, via, "c",
            "t", 1U, none, request));
        REQUIRE_FALSE(ISSIRegister::makeRequest(RegisterType::QUERY, ISSIDomain::system(2U, 2U), UNIT,
            ISSIDomain(), 0U, via, "c", "t", 1U, none, request));
        REQUIRE_FALSE(ISSIRegister::makeRequest(RegisterType::QUERY, HOME,
            ISSIUri::su(2U, 2U, 0x11U, SERVING, UserType::SU), ISSIDomain(), 0U, via, "c", "t", 1U, none, request));
        REQUIRE_FALSE(ISSIRegister::makeRequest(RegisterType::QUERY, HOME, ISSIUri::domainOnly(HOME),
            ISSIDomain(), 0U, via, "c", "t", 1U, none, request));
        REQUIRE_FALSE(ISSIRegister::makeRequest(RegisterType::QUERY, HOME, UNIT, ISSIDomain(), 0U, via, "c", "", 1U,
            none, request));
        REQUIRE_FALSE(ISSIRegister::makeRequest(RegisterType::QUERY, HOME, UNIT, ISSIDomain(), 0U, via, "", "t",
            1U, none, request));

        ISSIRegister::RegisterParameters badMode;
        badMode.vocoderModes = { 4U };
        REQUIRE_FALSE(ISSIRegister::makeRequest(RegisterType::QUERY, HOME, UNIT, ISSIDomain(), 0U, via, "c", "t",
            1U, badMode, request));
        REQUIRE(request.getMethod() == "OPTIONS");
    }
}

TEST_CASE("ISSI REGISTER 200 (OK) responses carry one binding at the responder (TIA-102.BACA-B-2 5.5)",
    "[p25][issi][sip]")
{
    SECTION("the home answers a registration with its own domain in the Contact, as TIA-102.CACC does") {
        const SIPMessage request = decode(CACC_REGISTER);
        ISSIRegister reg = readRegister(CACC_REGISTER);

        ISSIParameters profile;
        const char* const names[] = { "u-access", "u-dup", "u-sec", "u-gcall", "u-ucall", "u-upri", "u-iccall",
            "u-icsec", "u-icpri", "u-authtype", "u-availcheck", "u-prefsetup", "u-radioinhib" };
        const char* const values[] = { "1", "0", "0", "3", "0", "10", "0", "1", "10", "0", "1", "0", "0" };
        std::string content;
        for (uint32_t i = 0U; i < 13U; i++) {
            profile.add(names[i], values[i]);
            content += std::string(names[i]) + ":" + values[i] + "\r\n";
        }

        SIPMessage response;
        REQUIRE(reg.makeOk(request, HOME, false, 0xFFFFFFFFU, "a2c65498", profile, response));
        const std::string expected =
            "SIP/2.0 200 OK\r\n"
            "Via: SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK89a7\r\n"
            "From: <sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c19844\r\n"
            "To: <sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c65498\r\n"
            "Call-ID: 1-5498@192.168.0.1\r\n"
            "CSeq: 1 REGISTER\r\n"
            "Contact: <sip:00002002000011@02.002.00002.p25dr;user=TIA-P25-SU>\r\n"
            "Expires: 4294967295\r\n"
            "Allow: " + std::string(ISSI_SIP_ALLOW) + "\r\n"
            "Content-Disposition: session; handling=required\r\n"
            "Content-Type: application/x-tia-p25-issi\r\n"
            "Content-Length: " + std::to_string(content.length()) + "\r\n"
            "\r\n" + content;
        REQUIRE(encoded(response) == expected);
        REQUIRE(response.getHeaders("Contact").size() == 1U);

        // the requester reads the binding back
        bool present = false;
        ISSIUri contact;
        uint32_t expires = 0U;
        REQUIRE(ISSIRegister::readContact(response, present, contact));
        REQUIRE(present);
        REQUIRE(contact.getDomain() == HOME);
        REQUIRE(ISSIRegister::readExpires(response, present, expires));
        REQUIRE(expires == 0xFFFFFFFFU);
    }

    SECTION("a serving RFSS answers a Home Query with its own domain, and a Contact only when asked") {
        const SIPMessage request = decode(CACC_QUERY);
        ISSIRegister reg = readRegister(CACC_QUERY);

        SIPMessage response;
        REQUIRE(reg.makeOk(request, HOME, true, 86400U, "a2c54778", ISSIParameters(), response));
        const std::string expected =
            "SIP/2.0 200 OK\r\n"
            "Via: SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK89a7\r\n"
            "From: <sip:00001001000011@p25dr;user=TIA-P25-SU>;tag=a2c19844\r\n"
            "To: <sip:00001001000011@p25dr;user=TIA-P25-SU>;tag=a2c54778\r\n"
            "Call-ID: 1-5534@192.168.0.1\r\n"
            "CSeq: 1 REGISTER\r\n"
            "Contact: <sip:00001001000011@02.002.00002.p25dr;user=TIA-P25-SU>\r\n"
            "Expires: 86400\r\n"
            "Allow: " + std::string(ISSI_SIP_ALLOW) + "\r\n"
            "Content-Length: 0\r\n"
            "\r\n";
        REQUIRE(encoded(response) == expected);

        // a Serving Query for an object the querier has not registered is answered without one
        REQUIRE(reg.makeOk(request, HOME, false, 86400U, "a2c54778", ISSIParameters(), response));
        REQUIRE(response.getHeader("Contact") == nullptr);
        REQUIRE(*response.getHeader("Expires") == "86400");
    }

    SECTION("a deregistration is answered with Expires 0 and no Contact") {
        const SIPMessage request = decode(CACC_DEREGISTER);
        ISSIRegister reg = readRegister(CACC_DEREGISTER);

        SIPMessage response;
        REQUIRE(reg.makeOk(request, HOME, true, 86400U, "a2c68598", ISSIParameters(), response));
        REQUIRE(response.getStatusCode() == 200U);
        REQUIRE(*response.getHeader("To") == "<sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c68598");
        REQUIRE(response.getHeader("Contact") == nullptr);
        REQUIRE(*response.getHeader("Expires") == "0");
    }

    SECTION("responses that break Table 42 are not built") {
        const SIPMessage request = decode(CACC_REGISTER);
        ISSIRegister reg = readRegister(CACC_REGISTER);
        SIPMessage response = SIPMessage::response(500U, "Server Internal Error");
        REQUIRE_FALSE(reg.makeOk(request, HOME, false, 0U, "a", ISSIParameters(), response));
        REQUIRE_FALSE(reg.makeOk(request, ISSIDomain(), false, 60U, "a", ISSIParameters(), response));
        REQUIRE_FALSE(ISSIRegister().makeOk(request, HOME, false, 60U, "a", ISSIParameters(), response));

        ISSIRegister query = readRegister(CACC_QUERY);
        REQUIRE_FALSE(query.makeOk(request, HOME, true, 0U, "a", ISSIParameters(), response));
        REQUIRE(response.getStatusCode() == 500U);
    }
}

TEST_CASE("ISSI REGISTER failures carry their TIA-102.BACA-B-2 Table 24 condition", "[p25][issi][sip]")
{
    SECTION("each mobility management code has its status and text") {
        struct Row {
            ConditionCode::E code;
            uint16_t status;
            const char* text;
        };
        const Row rows[] = {
            { ConditionCode::MME_SU_REG_DISALLOWED, 403U, "SU not authorized" },
            { ConditionCode::MME_SG_REG_DISALLOWED, 403U, "SG not authorized" },
            { ConditionCode::MME_MUST_CONFIRM_SU_PRESENCE, 403U, "SU presence confirmation required" },
            { ConditionCode::GEN_PROC_UNSUPPORTED, 403U, "Requested procedure not supported" },
            { ConditionCode::MME_SG_UNKNOWN, 404U, "Unknown target group" },
            { ConditionCode::MME_SU_UNKNOWN, 404U, "Unknown SU" },
            { ConditionCode::MME_OBJECT_UNKNOWN, 404U, "Unknown Mobility Object" },
            { ConditionCode::MME_OBJECT_REG_DISALLOWED, 403U, "Registration of mobility object disallowed" },
            { ConditionCode::MME_SU_AUTHEN_REQUIRED, 403U, "SU Requires Authentication" },
            { ConditionCode::MME_PROCESSING_HOME_QUERY, 183U, "Query processing in progress" },
            { ConditionCode::MME_SU_INFO_NOT_AUTHOR, 403U, "SU info not authorized" },
            { ConditionCode::MME_OBJ_NOT_REG_AT_SERV, 403U,
                "Mobility object is not registered at this Serving RFSS" },
        };

        const SIPMessage request = decode(CACC_REGISTER);
        for (const Row& row : rows) {
            INFO((int)row.code);
            REQUIRE(ISSIRegister::statusOf(row.code) == row.status);
            REQUIRE(std::string(ISSIRegister::textOf(row.code)) == row.text);

            SIPMessage response;
            REQUIRE(ISSIRegister::makeFailure(request, row.code, HOME, WarningRole::HOME, "b1", response));
            REQUIRE(response.getStatusCode() == row.status);

            SIPWarning warning;
            REQUIRE(ISSIRegister::readCondition(response, warning));
            REQUIRE(warning.getConditionCode() == (uint8_t)row.code);
            REQUIRE(warning.getConditionText() == row.text);
            REQUIRE(warning.getRole() == WarningRole::HOME);
            REQUIRE(warning.getDomain() == HOME);
        }
    }

    SECTION("a refused registration matches the TIA-102.CACC 403, named by the responding home") {
        const std::string register_ = replaced(replaced(replaced(replaced(CACC_REGISTER,
            "02.002.00002.p25dr SIP", "02.ad5.00001.p25dr SIP"),
            "01.001.00001.p25dr;branch", "01.ad5.00001.p25dr;branch"), "1-5498", "1-5775"), "a2c19844", "a2c68149");
        SIPMessage request = decode(replaced(replaced(replaced(register_,
            "From: <sip:00002002000011@", "From: <sip:00001ad5000011@"),
            "To: <sip:00002002000011@", "To: <sip:00001ad5000011@"),
            "Contact: <sip:00002002000011@01.001.00001", "Contact: <sip:00001ad5000011@01.ad5.00001"));

        SIPMessage response;
        REQUIRE(ISSIRegister::makeFailure(request, ConditionCode::MME_SU_REG_DISALLOWED,
            ISSIDomain::rfss(0x00001U, 0xAD5U, 0x02U), WarningRole::NONE, "a2c65468", response));

        // TIA-102.BACA-B-2 3.5.18 names the RFSS where the condition occurred, the home here; the CACC example
        // names the serving RFSS instead. Hexadecimal is written in upper case (TIA-102.BACA-B-2 3.4.1).
        const std::string expected = replaced(withOwnAllow(CACC_FORBIDDEN), "Warning: 399 01.ad5.00001.p25dr",
            "Warning: 399 02.AD5.00001.p25dr");
        REQUIRE(encoded(response) == expected);
    }

    SECTION("the requester reads the condition from any Warning element") {
        SIPWarning warning;
        REQUIRE(ISSIRegister::readCondition(decode(CACC_FORBIDDEN), warning));
        REQUIRE(warning.getConditionCode() == 0x18U);
        REQUIRE(warning.getConditionText() == "SU not authorized");
        REQUIRE(warning.getDomain() == ISSIDomain::rfss(0x00001U, 0xAD5U, 0x01U));

        SIPMessage response = SIPMessage::response(404U, "Not Found");
        response.addHeader("Warning", "301 isi.example \"Away, maybe\", 399 02.002.00002.p25dr \"TIA-P25-ISSI-22\"");
        REQUIRE(ISSIRegister::readCondition(response, warning));
        REQUIRE(warning.getConditionCode() == 0x22U);

        SIPMessage plain = SIPMessage::response(403U, "Forbidden");
        plain.addHeader("Warning", "301 isi.example \"Away\"");
        SIPWarning unchanged = warning;
        REQUIRE_FALSE(ISSIRegister::readCondition(plain, warning));
        REQUIRE_FALSE(ISSIRegister::readCondition(SIPMessage::response(403U, "Forbidden"), warning));
        REQUIRE(warning.getConditionCode() == unchanged.getConditionCode());
    }

    SECTION("codes with no fixed status are not built into a response") {
        const SIPMessage request = decode(CACC_REGISTER);
        SIPMessage response = SIPMessage::response(500U, "Server Internal Error");
        REQUIRE(ISSIRegister::statusOf(ConditionCode::GEN_MANUF_DISCRETION) == 0U);
        REQUIRE_FALSE(ISSIRegister::makeFailure(request, ConditionCode::GEN_MANUF_DISCRETION, HOME,
            WarningRole::NONE, "b1", response));
        REQUIRE_FALSE(ISSIRegister::makeFailure(request, (ConditionCode::E)0x0AU, HOME, WarningRole::NONE, "b1",
            response));
        REQUIRE_FALSE(ISSIRegister::makeFailure(request, ConditionCode::MME_SU_UNKNOWN, ISSIDomain(),
            WarningRole::NONE, "b1", response));
        REQUIRE(response.getStatusCode() == 500U);
    }
}
