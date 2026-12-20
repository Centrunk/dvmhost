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
#include "common/p25/issi/ISSIParameters.h"
#include "common/p25/issi/SIPBody.h"
#include "common/p25/issi/SIPMessage.h"
#include "common/Utils.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

namespace
{
    // TIA-102.CACC REG_SU_OK_COMPACT F2: the user service profile in compact form. The document states
    // Content-Length 98 for these 109 bytes, so the stated length is not used.
    const std::string CACC_USP_COMPACT =
        "u-as:1\r\n"
        "u-d:0\r\n"
        "u-s:0\r\n"
        "u-g:3\r\n"
        "u-uc:0\r\n"
        "u-p:10\r\n"
        "u-icc:0\r\n"
        "u-ics:1\r\n"
        "u-icp:10\r\n"
        "u-at:0\r\n"
        "u-ac:1\r\n"
        "u-prf:0\r\n"
        "u-rdinh:0\r\n";

    // TIA-102.CACC REG_SU_OK_DEVELOPED F2: the same user service profile in long form
    const std::string CACC_USP_LONG =
        "u-access:1\r\n"
        "u-dup:0\r\n"
        "u-sec:0\r\n"
        "u-gcall:3\r\n"
        "u-ucall:0\r\n"
        "u-upri:10\r\n"
        "u-iccall:0\r\n"
        "u-icsec:1\r\n"
        "u-icpri:10\r\n"
        "u-authtype:0\r\n"
        "u-availcheck:1\r\n"
        "u-prefsetup:0\r\n"
        "u-radioinhib:0\r\n";

    // TIA-102.CACC 4.5 SG registration F2: the group service profile
    const std::string CACC_GSP =
        "g-access:1\r\n"
        "g-agroup:B45661A27271\r\n"
        "g-pri:1\r\n"
        "g-ecap:1\r\n"
        "g-eprempt:0\r\n"
        "g-rfhangt:0\r\n"
        "g-ccsetupT:0\r\n"
        "g-intmode:0\r\n"
        "g-sec:3\r\n"
        "g-ic:0\r\n"
        "g-icsecstart:0\r\n";

    /* Decodes a body, requiring success. */
    ISSIParameters decoded(const std::string& content)
    {
        ISSIParameters parameters;
        const char* reason = nullptr;
        bool ok = parameters.decode(content, &reason);
        INFO(content << " -> " << (reason != nullptr ? reason : ""));
        REQUIRE(ok);
        return parameters;
    }

    /* Encodes parameters, requiring success. */
    std::string encoded(const ISSIParameters& parameters)
    {
        std::string content;
        REQUIRE(parameters.encode(content));
        return content;
    }
} // namespace

TEST_CASE("ISSI parameters decode the TIA-102.CACC service profiles", "[p25][issi][sip]") {
    SECTION("Compact and long user service profiles decode alike") {
        ISSIParameters compact = decoded(CACC_USP_COMPACT);
        ISSIParameters full = decoded(CACC_USP_LONG);

        REQUIRE(compact.parameters().size() == 13U);
        REQUIRE(full.parameters().size() == 13U);
        for (size_t i = 0U; i < 13U; i++) {
            REQUIRE(compact.parameters()[i].name == full.parameters()[i].name);
            REQUIRE(compact.parameters()[i].value == full.parameters()[i].value);
        }

        REQUIRE(compact.parameters()[0U].name == "u-access");
        REQUIRE(compact.parameters()[12U].name == "u-radioinhib");
        REQUIRE(*compact.get("u-upri") == "10");
        REQUIRE(*compact.get("U-P") == "10");
        REQUIRE(*compact.get("u-ics") == "1");
        REQUIRE(compact.get("u-authparm") == nullptr);
    }

    SECTION("A compact profile encodes as the long CACC profile") {
        REQUIRE(encoded(decoded(CACC_USP_COMPACT)) == CACC_USP_LONG);
        REQUIRE(encoded(decoded(CACC_USP_LONG)) == CACC_USP_LONG);
    }

    SECTION("The group service profile round trips and keeps g-ccsetupT") {
        ISSIParameters gsp = decoded(CACC_GSP);
        REQUIRE(gsp.parameters().size() == 11U);
        REQUIRE(gsp.parameters()[6U].name == "g-ccsetupT");
        REQUIRE(*gsp.get("g-agroup") == "B45661A27271");
        REQUIRE(*gsp.get("G-CCSETUPT") == "0");
        REQUIRE(*gsp.get("g-c") == "0");
        REQUIRE(encoded(gsp) == CACC_GSP);
    }

    SECTION("Register parameters in long and compact form") {
        REQUIRE(*decoded("r-presence:1\r\n").get("r-presence") == "1");
        REQUIRE(decoded("r-p:1\r\n").parameters()[0U].name == "r-presence");
    }

    SECTION("The ISSI part of the CACC group call body has no line ending of its own") {
        SIPMessage message = SIPMessage::request("INVITE", "sip:000020020064@p25dr;user=TIA-P25-SG");
        message.addHeader("Content-Type", "multipart/mixed; boundary=\"P25 ISSI body boundary\"");
        message.setBody(
            "--P25 ISSI body boundary\r\n"
            "Content-Type: application/sdp\r\n"
            "\r\n"
            "v=0\r\n"
            "\r\n"
            "--P25 ISSI body boundary\r\n"
            "Content-Type: application/x-tia-p25-issi\r\n"
            "\r\n"
            "c-protected:1\r\n"
            "--P25 ISSI body boundary--");

        std::vector<SIPBody::Part> parts;
        REQUIRE(SIPBody::decode(message, parts));
        REQUIRE(parts.size() == 2U);
        REQUIRE(parts[1U].content == "c-protected:1");

        ISSIParameters call = decoded(parts[1U].content);
        REQUIRE(call.parameters().size() == 1U);
        REQUIRE(*call.get("c-prot") == "1");
    }
}

TEST_CASE("ISSI parameter names map to their long form", "[p25][issi][sip]") {
    struct NamePair {
        const char* compact;
        const char* full;
    };

    // pairs taken from the TIA-102.BACA-B-2 3.8 ABNF, chosen where compact names look alike
    const NamePair pairs[] = {
        { "g-as", "g-access" }, { "g-h", "g-rfhangt" }, { "g-c", "g-ccsetupT" }, { "g-ic", "g-ic" },
        { "g-ics", "g-icsecstart" }, { "g-als", "g-alias" }, { "u-as", "u-access" }, { "u-apa", "u-authparm" },
        { "u-apo", "u-authpol" }, { "u-rdinh", "u-radioinhib" }, { "u-pd", "u-packetdata" },
        { "r-us", "r-ucall-sec" }, { "r-uc", "r-ucall-clear" }, { "r-gc", "r-gcall-clear" },
        { "r-sd-gc", "r-sd-egroupc" }, { "r-sd-ru", "r-sd-runinhibit" }, { "r-ru", "r-roam-unit" },
        { "r-sd-re", "r-sd-rume" }, { "r-as", "r-adjsite" }, { "r-rk", "r-rfss-known" },
        { "r-vmc", "r-vmodecap" }, { "r-p", "r-presence" }, { "r-pd", "r-pdata" }, { "r-r", "r-roaming" },
        { "r-rg", "r-roam-grp" }, { "r-c", "r-confirm" }, { "r-vm", "r-vocodermode" },
        { "snc-c", "snc-change" }, { "c-r", "c-resavail" }, { "c-i", "c-initrans" }, { "c-prf", "c-pref" },
        { "c-d", "c-duplex" }, { "c-icr", "c-incallroaming" }, { "c-gct", "c-groupcalltype" },
        { "c-prot", "c-protected" }, { "c-ctxrp", "c-consoletransmitrequestpriority" }
    };

    for (const NamePair& pair : pairs) {
        INFO(pair.compact);
        REQUIRE(ISSIParameters::canonicalName(pair.compact) == pair.full);
        REQUIRE(ISSIParameters::canonicalName(pair.full) == pair.full);
        REQUIRE(ISSIParameters::canonicalName(strtoupper(pair.compact)) == pair.full);
    }

    SECTION("Unknown and manufacturer names are kept in lower case") {
        REQUIRE(ISSIParameters::canonicalName("G-M90-Foo") == "g-m90-foo");
        REQUIRE(ISSIParameters::canonicalName("u-man90-bar") == "u-man90-bar");
        REQUIRE(ISSIParameters::canonicalName("x-Unknown") == "x-unknown");
        REQUIRE(*decoded("G-M90-Foo:Bar\r\n").get("g-m90-FOO") == "Bar");
    }
}

TEST_CASE("ISSI parameters decode tolerated forms", "[p25][issi][sip]") {
    SECTION("Bare LF endings, a last line with no ending, empty lines and padding") {
        ISSIParameters parameters = decoded("\r\nc-resavail:1\n\n  c-initrans : 0 \t\r\n\r\nc-pref:1");
        REQUIRE(parameters.parameters().size() == 3U);
        REQUIRE(*parameters.get("c-resavail") == "1");
        REQUIRE(*parameters.get("c-initrans") == "0");
        REQUIRE(*parameters.get("c-pref") == "1");
    }

    SECTION("Values may hold spaces, colons, quotes and UTF-8") {
        ISSIParameters parameters = decoded(
            "r-vocodermode:1 0 \r\n"
            "g-alias:\"Fire: Ops\"\r\n"
            "u-alias:\"Gr\xC3\xBC\xC3\x9F" "e\"\r\n");
        REQUIRE(*parameters.get("r-vm") == "1 0");
        REQUIRE(*parameters.get("g-als") == "\"Fire: Ops\"");
        REQUIRE(*parameters.get("u-als") == "\"Gr\xC3\xBC\xC3\x9F" "e\"");
    }

    SECTION("A repeated parameter keeps every instance in order") {
        ISSIParameters parameters = decoded(
            "r-adjsite:01 00002 001 01 02 0001 FFFF 01 0\r\n"
            "r-roam-unit:1\r\n"
            "r-as:02 00002 001 01 03 0002 FFFF 01 0\r\n");
        std::vector<std::string> sites = parameters.getAll("r-adjsite");
        REQUIRE(sites.size() == 2U);
        REQUIRE(sites[0U] == "01 00002 001 01 02 0001 FFFF 01 0");
        REQUIRE(sites[1U] == "02 00002 001 01 03 0002 FFFF 01 0");
        REQUIRE(*parameters.get("r-as") == sites[0U]);
    }

    SECTION("An empty value is kept for the caller to judge") {
        REQUIRE(decoded("g-alias:\r\n").get("g-alias")->empty());
    }

    SECTION("An empty body has no parameters") {
        REQUIRE(decoded("").parameters().empty());
        REQUIRE(decoded("\r\n \r\n\t\n").parameters().empty());
    }

    SECTION("The parameter limit") {
        std::string atLimit;
        for (uint32_t i = 0U; i < ISSI_BODY_MAX_PARAMETERS; i++)
            atLimit += "r-adjsite:x\r\n";

        REQUIRE(decoded(atLimit).parameters().size() == ISSI_BODY_MAX_PARAMETERS);

        ISSIParameters parameters;
        const char* reason = nullptr;
        REQUIRE_FALSE(parameters.decode(atLimit + "r-adjsite:x\r\n", &reason));
        REQUIRE(std::string(reason) == "too many parameters");
    }
}

TEST_CASE("ISSI parameters refuse malformed bodies", "[p25][issi][sip]") {
    const std::string malformed[] = {
        "c-resavail\r\n",                       // no colon
        "c-resavail:1\r\nc-pref\r\n",           // no colon on a later line
        ":1\r\n",                               // empty name
        "  :1\r\n",                             // blank name
        "r- vmodecap:0 1 \r\n",                 // the B-2 ABNF typo is not a token
        "c pref:1\r\n",                         // space inside the name
        "c-pref;x:1\r\n",                       // separator inside the name
        "\"c-pref\":1\r\n",                     // quoted name
        "c-pref:1\rc-resavail:1\r\n",           // bare CR inside a line
        "c-pref:1\r\r\n",                       // CR before the line ending
        std::string("c-pref:1\0\r\n", 11U),     // NUL
        "c-pref:\x01\r\n",                      // control character in the value
        "c-pref:1\x7F\r\n"                      // DEL in the value
    };

    for (const std::string& content : malformed) {
        INFO(content);
        ISSIParameters parameters = decoded("c-initrans:1\r\n");

        const char* reason = nullptr;
        REQUIRE_FALSE(parameters.decode(content, &reason));
        REQUIRE(reason != nullptr);

        // a failed decode leaves the previous parameters in place
        REQUIRE(parameters.parameters().size() == 1U);
        REQUIRE(*parameters.get("c-initrans") == "1");
    }

    SECTION("A null reason is allowed") {
        ISSIParameters parameters;
        REQUIRE_FALSE(parameters.decode("c-resavail\r\n"));
    }
}

TEST_CASE("ISSI parameters encode", "[p25][issi][sip]") {
    SECTION("Long names, values as given, and the B-2 list and authparm spacing") {
        ISSIParameters parameters;
        parameters.add("r-p", "1");
        parameters.add("r-vm", "1 0 ");
        parameters.add("c-r", "1");

        REQUIRE(encoded(parameters) ==
            "r-presence:1\r\n"
            "r-vocodermode:1 0 \r\n"
            "c-resavail:1\r\n");
    }

    SECTION("No parameters encode as an empty body") {
        ISSIParameters parameters;
        std::string content = "stale";
        REQUIRE(parameters.encode(content));
        REQUIRE(content.empty());
    }

    SECTION("Remove takes every instance in any name form") {
        ISSIParameters parameters = decoded("r-as:a\r\nc-pref:1\r\nr-adjsite:b\r\n");
        parameters.remove("R-AS");
        REQUIRE(parameters.getAll("r-adjsite").empty());
        REQUIRE(encoded(parameters) == "c-pref:1\r\n");

        parameters.remove("c-resavail");
        REQUIRE(parameters.parameters().size() == 1U);
    }

    SECTION("Names and values that would change the body are refused") {
        const ISSIParameters::Parameter refused[] = {
            { "c-pref", "1\r\nc-resavail:1" },
            { "c-pref", "1\n" },
            { "c-pref", "1\r" },
            { "c-pref", std::string("1\0", 2U) },
            { "c pref", "1" },
            { "c-pref:", "1" },
            { "", "1" }
        };

        for (const ISSIParameters::Parameter& parameter : refused) {
            INFO(parameter.name << "=" << parameter.value);
            ISSIParameters parameters;
            parameters.add("c-initrans", "0");
            parameters.add(parameter.name, parameter.value);

            std::string content = "unchanged";
            REQUIRE_FALSE(parameters.encode(content));
            REQUIRE(content == "unchanged");
        }
    }
}
