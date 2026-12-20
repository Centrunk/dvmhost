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
#include "common/p25/issi/SIPBody.h"
#include "common/p25/issi/SIPMessage.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

namespace
{
    // TIA-102.CACC protected mode group call F2: the multipart body of a home-to-serving INVITE, whose
    // Content-Length the document states as 330
    const std::string CACC_SDP =
        "v=0\r\n"
        "o=- 14492751 44927511 IN IP4 192.168.0.2\r\n"
        "s=TIA-P25-Groupcall\r\n"
        "t=0 0\r\n"
        "c=IN IP4 192.168.0.2\r\n"
        "m=audio 25000 RTP/AVP 100\r\n"
        "a=rtpmap:100 X-TIA-P25-IMBE/8000\r\n";
    const std::string CACC_ISSI = "c-protected:1";
    const std::string CACC_BODY =
        "--P25 ISSI body boundary\r\n"
        "Content-Type: application/sdp\r\n"
        "\r\n" + CACC_SDP +
        "\r\n"
        "--P25 ISSI body boundary\r\n"
        "Content-Type: application/x-tia-p25-issi\r\n"
        "\r\n" + CACC_ISSI + "\r\n"
        "--P25 ISSI body boundary--";
    const std::string CACC_CONTENT_TYPE = "multipart/mixed; boundary=\"P25 ISSI body boundary\"";

    /* Creates an INVITE carrying a body under a Content-Type. */
    SIPMessage withBody(const std::string& contentType, const std::string& body)
    {
        SIPMessage message = SIPMessage::request("INVITE", "sip:000020020064@p25dr;user=TIA-P25-SG");
        message.addHeader("Content-Type", contentType);
        message.setBody(body);
        return message;
    }

    /* Creates a body part. */
    SIPBody::Part makePart(const std::string& contentType, const std::string& content)
    {
        SIPBody::Part part;
        part.contentType = contentType;
        part.content = content;
        return part;
    }
} // namespace

TEST_CASE("ISSI SIP bodies read and write the CACC multipart example", "[p25][issi][sip]")
{
    REQUIRE(CACC_BODY.length() == 330U);

    SECTION("decode") {
        std::vector<SIPBody::Part> parts;
        REQUIRE(SIPBody::decode(withBody(CACC_CONTENT_TYPE, CACC_BODY), parts));
        REQUIRE(parts.size() == 2U);
        REQUIRE(parts[0U].contentType == "application/sdp");
        REQUIRE(parts[0U].contentDisposition.empty());
        REQUIRE(parts[0U].content == CACC_SDP);
        REQUIRE(parts[1U].contentType == "application/x-tia-p25-issi");
        REQUIRE(parts[1U].content == CACC_ISSI);
    }

    SECTION("encode") {
        SIPMessage message = SIPMessage::request("INVITE", "sip:000020020064@p25dr;user=TIA-P25-SG");
        message.addHeader("Priority", "8;a");

        std::vector<SIPBody::Part> parts = { makePart(ISSI_SIP_CONTENT_SDP, CACC_SDP), makePart(ISSI_SIP_CONTENT_ISSI, CACC_ISSI) };
        REQUIRE(SIPBody::encode(parts, ISSI_SIP_DISPOSITION_REQUIRED, message));
        REQUIRE(message.getBody() == CACC_BODY);

        // the CACC header order: Content-Type, Content-Disposition, MIME-Version, then Content-Length
        std::string encoded;
        REQUIRE(message.encode(encoded));
        REQUIRE(encoded ==
            "INVITE sip:000020020064@p25dr;user=TIA-P25-SG SIP/2.0\r\n"
            "Priority: 8;a\r\n"
            "Content-Type: multipart/mixed; boundary=\"P25 ISSI body boundary\"\r\n"
            "Content-Disposition: session; handling=required\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Length: 330\r\n"
            "\r\n" + CACC_BODY);
    }
}

TEST_CASE("ISSI SIP bodies read and write single bodies", "[p25][issi][sip]")
{
    SECTION("a typed body with its disposition") {
        SIPMessage message = withBody("application/x-tia-p25-issi", "u-as:1\r\nu-d:0\r\n");
        message.addHeader("Content-Disposition", "session; handling=required");

        std::vector<SIPBody::Part> parts;
        REQUIRE(SIPBody::decode(message, parts));
        REQUIRE(parts.size() == 1U);
        REQUIRE(parts[0U].contentType == "application/x-tia-p25-issi");
        REQUIRE(parts[0U].contentDisposition == "session; handling=required");
        REQUIRE(parts[0U].content == "u-as:1\r\nu-d:0\r\n");
    }

    SECTION("the CACC REGISTER body, sent with no Content-Type, is kept untyped") {
        SIPMessage message = SIPMessage::request("REGISTER", "sip:02.002.00002.p25dr");
        message.setBody("r-presence:1\r\n");

        std::vector<SIPBody::Part> parts;
        REQUIRE(SIPBody::decode(message, parts));
        REQUIRE(parts.size() == 1U);
        REQUIRE(parts[0U].contentType.empty());
        REQUIRE(parts[0U].content == "r-presence:1\r\n");
    }

    SECTION("no body yields no part, and writing none removes the body") {
        SIPMessage message = SIPMessage::request("BYE", "sip:a@p25dr");
        message.addHeader("Content-Type", "application/sdp");

        std::vector<SIPBody::Part> parts = { makePart("x/y", "kept") };
        REQUIRE(SIPBody::decode(message, parts));
        REQUIRE(parts.empty());

        SIPMessage written = withBody(CACC_CONTENT_TYPE, CACC_BODY);
        written.addHeader("MIME-Version", "1.0");
        written.addHeader("Content-Disposition", "session; handling=required");
        REQUIRE(SIPBody::encode(std::vector<SIPBody::Part>(), ISSI_SIP_DISPOSITION_REQUIRED, written));
        REQUIRE(written.getBody().empty());
        REQUIRE(written.getHeader("Content-Type") == nullptr);
        REQUIRE(written.getHeader("Content-Disposition") == nullptr);
        REQUIRE(written.getHeader("MIME-Version") == nullptr);
    }

    SECTION("a single body is written with the message disposition") {
        SIPMessage message = SIPMessage::request("OPTIONS", "sip:p25dr");
        std::vector<SIPBody::Part> parts = { makePart(ISSI_SIP_CONTENT_ISSI, "r-ucall-sec:1\r\n") };
        REQUIRE(SIPBody::encode(parts, ISSI_SIP_DISPOSITION_REQUIRED, message));

        std::string encoded;
        REQUIRE(message.encode(encoded));
        REQUIRE(encoded ==
            "OPTIONS sip:p25dr SIP/2.0\r\n"
            "Content-Type: application/x-tia-p25-issi\r\n"
            "Content-Disposition: session; handling=required\r\n"
            "Content-Length: 15\r\n"
            "\r\n"
            "r-ucall-sec:1\r\n");
    }
}

TEST_CASE("ISSI SIP multipart bodies accept the RFC 2046 forms", "[p25][issi][sip]")
{
    SECTION("bare LF endings, preamble, epilogue, padding and a token boundary") {
        const std::string body =
            "preamble text\n"
            "--abc  \t\n"
            "c: application/sdp\n"
            "X-Other: skipped\n"
            "  folded\n"
            "\n"
            "v=0\n"
            "\n"
            "--abc\n"
            "Content-Type: application/x-tia-p25-issi\n"
            "Content-Disposition: session;\n"
            " handling=optional\n"
            "\n"
            "c-protected:1\n"
            "--abc--\r\n"
            "epilogue\r\n";

        std::vector<SIPBody::Part> parts;
        REQUIRE(SIPBody::decode(withBody("Multipart/MIXED ; BOUNDARY=abc", body), parts));
        REQUIRE(parts.size() == 2U);
        REQUIRE(parts[0U].contentType == "application/sdp");
        REQUIRE(parts[0U].content == "v=0\n");
        REQUIRE(parts[1U].contentDisposition == "session; handling=optional");
        REQUIRE(parts[1U].content == "c-protected:1");
    }

    SECTION("an empty part and a part with no headers") {
        const std::string body = "--b\r\n\r\n--b\r\n\r\nraw\r\n--b--";

        std::vector<SIPBody::Part> parts;
        REQUIRE(SIPBody::decode(withBody("multipart/mixed;boundary=b", body), parts));
        REQUIRE(parts.size() == 2U);
        REQUIRE(parts[0U].contentType.empty());
        REQUIRE(parts[0U].content.empty());
        REQUIRE(parts[1U].contentType.empty());
        REQUIRE(parts[1U].content == "raw");
    }

    SECTION("a written body reads back with binary content intact") {
        const std::string binary("a\0\r\nb", 5U);
        std::vector<SIPBody::Part> parts = { makePart(ISSI_SIP_CONTENT_SDP, CACC_SDP), makePart("application/x-tia-p25-issi-90", binary),
            makePart(ISSI_SIP_CONTENT_ISSI, "") };
        parts[1U].contentDisposition = "session; handling=optional";

        SIPMessage message = SIPMessage::request("INVITE", "sip:a@p25dr");
        REQUIRE(SIPBody::encode(parts, ISSI_SIP_DISPOSITION_REQUIRED, message));

        std::string encoded;
        REQUIRE(message.encode(encoded));
        SIPMessage decoded;
        REQUIRE(decoded.decode((const uint8_t*)encoded.data(), (uint32_t)encoded.length()));

        std::vector<SIPBody::Part> read;
        REQUIRE(SIPBody::decode(decoded, read));
        REQUIRE(read.size() == 3U);
        for (size_t i = 0U; i < 3U; i++) {
            INFO(i);
            REQUIRE(read[i].contentType == parts[i].contentType);
            REQUIRE(read[i].contentDisposition == parts[i].contentDisposition);
            REQUIRE(read[i].content == parts[i].content);
        }
    }

    SECTION("the part limit holds at and past its maximum") {
        std::string body;
        for (uint32_t i = 0U; i < ISSI_SIP_MAX_BODY_PARTS; i++)
            body += "--b\r\nContent-Type: application/sdp\r\n\r\nx\r\n";

        std::vector<SIPBody::Part> parts;
        REQUIRE(SIPBody::decode(withBody("multipart/mixed; boundary=b", body + "--b--"), parts));
        REQUIRE(parts.size() == ISSI_SIP_MAX_BODY_PARTS);

        body += "--b\r\nContent-Type: application/sdp\r\n\r\nx\r\n";
        REQUIRE_FALSE(SIPBody::decode(withBody("multipart/mixed; boundary=b", body + "--b--"), parts));
        REQUIRE(parts.size() == ISSI_SIP_MAX_BODY_PARTS);

        std::vector<SIPBody::Part> tooMany(ISSI_SIP_MAX_BODY_PARTS + 1U, makePart(ISSI_SIP_CONTENT_SDP, "x"));
        SIPMessage message = SIPMessage::request("INVITE", "sip:a@p25dr");
        REQUIRE_FALSE(SIPBody::encode(tooMany, "", message));
    }
}

TEST_CASE("ISSI SIP bodies refuse malformed and unsafe bodies", "[p25][issi][sip]")
{
    SECTION("malformed multipart bodies are refused and leave the parts unchanged") {
        const std::string part = "--b\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n";
        struct Case {
            const char* name;
            std::string contentType;
            std::string body;
        };

        const std::string boundary71(71U, 'x');
        const std::vector<Case> cases = {
            { "no boundary", "multipart/mixed", part + "--b--" },
            { "empty boundary", "multipart/mixed; boundary=\"\"", part + "--b--" },
            { "two boundaries", "multipart/mixed; boundary=b; boundary=c", part + "--b--" },
            { "boundary too long", "multipart/mixed; boundary=" + boundary71, "--" + boundary71 + "\r\n\r\nx\r\n--" + boundary71 + "--" },
            { "boundary ending in a space", "multipart/mixed; boundary=\"b \"", "--b \r\n\r\nx\r\n--b --" },
            { "unclosed quote", "multipart/mixed; boundary=\"b", part + "--b--" },
            { "other multipart subtype", "multipart/alternative; boundary=b", part + "--b--" },
            { "no delimiter", "multipart/mixed; boundary=b", "just text" },
            { "no close delimiter", "multipart/mixed; boundary=b", part },
            { "close delimiter only", "multipart/mixed; boundary=b", "--b--" },
            { "text after a delimiter", "multipart/mixed; boundary=b", "--bogus\r\n\r\nx\r\n--b--" },
            { "headers with no empty line", "multipart/mixed; boundary=b", "--b\r\nContent-Type: application/sdp\r\n--b--" },
            { "header line with no colon", "multipart/mixed; boundary=b", "--b\r\nnot a header\r\n\r\nx\r\n--b--" },
            { "two part Content-Types", "multipart/mixed; boundary=b", "--b\r\nc: a/b\r\nContent-Type: a/c\r\n\r\nx\r\n--b--" },
            { "fold with no header", "multipart/mixed; boundary=b", "--b\r\n folded\r\n\r\nx\r\n--b--" }
        };

        for (const Case& c : cases) {
            INFO(c.name);
            std::vector<SIPBody::Part> parts = { makePart("kept/type", "kept") };
            const char* reason = nullptr;
            REQUIRE_FALSE(SIPBody::decode(withBody(c.contentType, c.body), parts, &reason));
            REQUIRE(reason != nullptr);
            REQUIRE(parts.size() == 1U);
            REQUIRE(parts[0U].content == "kept");
        }
    }

    SECTION("bodies that would change the body structure are not written") {
        const std::string dash = std::string("--") + ISSI_SIP_BODY_BOUNDARY;
        SIPMessage original = SIPMessage::request("INVITE", "sip:a@p25dr");
        original.addHeader("Content-Type", "application/sdp");
        original.setBody("kept");

        SIPBody::Part withDisposition = makePart(ISSI_SIP_CONTENT_SDP, "v=0\r\n");
        withDisposition.contentDisposition = "session";
        SIPBody::Part badDisposition = makePart(ISSI_SIP_CONTENT_SDP, "v=0\r\n");
        badDisposition.contentDisposition = "session\r\nX: y";

        const std::vector<std::vector<SIPBody::Part>> refused = {
            { makePart(ISSI_SIP_CONTENT_SDP, "a\r\n" + dash + "--\r\n"), makePart(ISSI_SIP_CONTENT_ISSI, "x") },
            { makePart(ISSI_SIP_CONTENT_SDP, dash + "\r\n"), makePart(ISSI_SIP_CONTENT_ISSI, "x") },
            { makePart(ISSI_SIP_CONTENT_SDP, "a\n" + dash), makePart(ISSI_SIP_CONTENT_ISSI, "x") },
            { withDisposition },
            { badDisposition, makePart(ISSI_SIP_CONTENT_ISSI, "x") },
            { makePart("", "x") },
            { makePart("  ", "x") },
            { makePart("application/sdp\r\nX: y", "x") },
            { makePart("multipart/mixed; boundary=c", "x"), makePart(ISSI_SIP_CONTENT_ISSI, "x") }
        };

        for (size_t i = 0U; i < refused.size(); i++) {
            INFO(i);
            SIPMessage message = original;
            REQUIRE_FALSE(SIPBody::encode(refused[i], ISSI_SIP_DISPOSITION_REQUIRED, message));
            REQUIRE(message.getBody() == "kept");
            REQUIRE(*message.getHeader("Content-Type") == "application/sdp");
        }

        SIPMessage message = original;
        REQUIRE_FALSE(SIPBody::encode({ makePart(ISSI_SIP_CONTENT_SDP, "x") }, "session\r\nX: y", message));
        REQUIRE(message.getBody() == "kept");
    }
}
