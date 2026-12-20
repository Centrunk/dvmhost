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
#include "common/p25/issi/ISSISdp.h"

#include <catch2/catch_test_macros.hpp>

#include <string>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

namespace
{
    // TIA-102.BACA-B 3.7.3.1: a group call offer of Native, Half Rate and Full Rate
    const std::string BACA_MULTIPLE_MODES =
        "v=0\r\n"
        "o=- 43278265 0 IN IP4 192.53.18.122\r\n"
        "s=TIA-P25-GroupCall\r\n"
        "c=IN IP4 192.53.18.122\r\n"
        "t=0 0\r\n"
        "m=audio 49298 RTP/AVP 102 101 100\r\n"
        "a=rtpmap:102 X-TIA-P25-Native/8000\r\n"
        "a=rtpmap:101 X-TIA-P25-HalfRate/8000\r\n"
        "a=rtpmap:100 X-TIA-P25-FullRate/8000\r\n";

    // TIA-102.BACA-B 3.7.3.2: a group call offer from an older RFSS
    const std::string BACA_OLDER_RFSS =
        "v=0\r\n"
        "o=- 43278265 0 IN IP4 192.53.18.122\r\n"
        "s=TIA-P25-GroupCall\r\n"
        "c=IN IP4 192.53.18.122\r\n"
        "t=0 0\r\n"
        "m=audio 49298 RTP/AVP 100\r\n"
        "a=rtpmap:100 X-TIA-P25-IMBE/8000\r\n";

    // TIA-102.CACC protected mode group call F2: t= before c=, and the group call name spelled "Groupcall"
    const std::string CACC_GROUP_CALL =
        "v=0\r\n"
        "o=- 14492751 44927511 IN IP4 192.168.0.2\r\n"
        "s=TIA-P25-Groupcall\r\n"
        "t=0 0\r\n"
        "c=IN IP4 192.168.0.2\r\n"
        "m=audio 25000 RTP/AVP 100\r\n"
        "a=rtpmap:100 X-TIA-P25-IMBE/8000\r\n";

    /* Decodes an announcement, requiring success. */
    ISSISdp decoded(const std::string& content)
    {
        ISSISdp sdp;
        const char* reason = nullptr;
        bool ok = sdp.decode(content, &reason);
        INFO(content << " -> " << (reason != nullptr ? reason : ""));
        REQUIRE(ok);
        return sdp;
    }

    /* Encodes an announcement, requiring success. */
    std::string encoded(const ISSISdp& sdp)
    {
        std::string content;
        REQUIRE(sdp.encode(content));
        return content;
    }

    /* Creates a valid announcement offering Full Rate. */
    ISSISdp fullRateOffer()
    {
        ISSISdp sdp;
        sdp.setSessionId("43278265");
        sdp.setSessionVersion("0");
        sdp.setOriginAddress("192.53.18.122");
        sdp.setSessionName(ISSI_SDP_GROUP_CALL);
        sdp.setConnectionAddress("192.53.18.122");
        sdp.setPort(49298U);
        sdp.addFormat(ISSI_SDP_PT_FULL_RATE, ISSI_SDP_FULL_RATE);
        return sdp;
    }
} // namespace

TEST_CASE("ISSI SDP encodes the TIA-102.BACA-B examples", "[p25][issi][sip]") {
    SECTION("3.7.3.1 offer of every vocoder mode") {
        ISSISdp sdp = fullRateOffer();
        sdp.clearFormats();
        sdp.addFormat(ISSI_SDP_PT_NATIVE, ISSI_SDP_NATIVE);
        sdp.addFormat(ISSI_SDP_PT_HALF_RATE, ISSI_SDP_HALF_RATE);
        sdp.addFormat(ISSI_SDP_PT_FULL_RATE, ISSI_SDP_FULL_RATE);
        REQUIRE(encoded(sdp) == BACA_MULTIPLE_MODES);
    }

    SECTION("3.7.3.2 offer from an older RFSS") {
        ISSISdp sdp = fullRateOffer();
        sdp.clearFormats();
        sdp.addFormat(ISSI_SDP_PT_FULL_RATE, ISSI_SDP_IMBE);
        REQUIRE(encoded(sdp) == BACA_OLDER_RFSS);
    }

    SECTION("Both examples decode and re-encode byte for byte") {
        ISSISdp sdp = decoded(BACA_MULTIPLE_MODES);
        REQUIRE(sdp.getSessionId() == "43278265");
        REQUIRE(sdp.getSessionVersion() == "0");
        REQUIRE(sdp.getOriginAddress() == "192.53.18.122");
        REQUIRE(sdp.getSessionName() == "TIA-P25-GroupCall");
        REQUIRE(sdp.getConnectionAddress() == "192.53.18.122");
        REQUIRE(sdp.getPort() == 49298U);
        REQUIRE_FALSE(sdp.getInactive());
        REQUIRE_FALSE(sdp.isType2());
        REQUIRE(sdp.formats().size() == 3U);
        REQUIRE(sdp.formats()[0U].payloadType == 102U);
        REQUIRE(sdp.formats()[0U].encodingName == "X-TIA-P25-Native");
        REQUIRE(sdp.formats()[1U].payloadType == 101U);
        REQUIRE(sdp.formats()[1U].encodingName == "X-TIA-P25-HalfRate");
        REQUIRE(sdp.formats()[2U].payloadType == 100U);
        REQUIRE(sdp.formats()[2U].encodingName == "X-TIA-P25-FullRate");
        REQUIRE(sdp.formats()[2U].clockRate == 8000U);
        REQUIRE(encoded(sdp) == BACA_MULTIPLE_MODES);

        REQUIRE(encoded(decoded(BACA_OLDER_RFSS)) == BACA_OLDER_RFSS);
    }

    SECTION("The B-2 origin example") {
        ISSISdp sdp = decoded(
            "v=0\r\n"
            "o=- 43258265 43258376 IN IP4 135.24.98.126\r\n"
            "s=TIA-P25-U2UCall\r\n"
            "t=0 0\r\n"
            "c=IN IP4 135.24.98.126\r\n"
            "m=audio 49280 RTP/AVP 100\r\n"
            "a=rtpmap:100 X-TIA-P25-FullRate/8000\r\n");
        REQUIRE(sdp.getSessionId() == "43258265");
        REQUIRE(sdp.getSessionVersion() == "43258376");
        REQUIRE(sdp.getOriginAddress() == "135.24.98.126");
    }
}

TEST_CASE("ISSI SDP decodes the TIA-102.CACC announcements", "[p25][issi][sip]") {
    SECTION("A group call offer with t= before c=") {
        ISSISdp sdp = decoded(CACC_GROUP_CALL);
        REQUIRE(sdp.getSessionId() == "14492751");
        REQUIRE(sdp.getSessionVersion() == "44927511");
        REQUIRE(sdp.getSessionName() == "TIA-P25-Groupcall");
        REQUIRE(sdp.getConnectionAddress() == "192.168.0.2");
        REQUIRE(sdp.getPort() == 25000U);
        REQUIRE(sdp.formats().size() == 1U);
        REQUIRE(sdp.formats()[0U].payloadType == ISSI_SDP_PT_FULL_RATE);
        REQUIRE(sdp.formats()[0U].encodingName == ISSI_SDP_IMBE);
        REQUIRE_FALSE(sdp.isType2());

        // re-encoding writes the RFC 4566 order the BACA examples use, c= before t=
        REQUIRE(encoded(sdp) ==
            "v=0\r\n"
            "o=- 14492751 44927511 IN IP4 192.168.0.2\r\n"
            "s=TIA-P25-Groupcall\r\n"
            "c=IN IP4 192.168.0.2\r\n"
            "t=0 0\r\n"
            "m=audio 25000 RTP/AVP 100\r\n"
            "a=rtpmap:100 X-TIA-P25-IMBE/8000\r\n");
    }

    SECTION("An older RFSS Type 2 answer uses port 0") {
        ISSISdp sdp = decoded(
            "v=0\r\n"
            "o=- 14492751 44927511 IN IP4 192.168.0.11\r\n"
            "s=TIA-P25-Groupcall\r\n"
            "t=0 0\r\n"
            "c=IN IP4 192.168.0.11\r\n"
            "m=audio 0 RTP/AVP 100\r\n"
            "a=rtpmap:100 X-TIA-P25-IMBE/8000\r\n");
        REQUIRE(sdp.getPort() == 0U);
        REQUIRE(sdp.isType2());
    }
}

TEST_CASE("ISSI SDP Type 2 offers and answers", "[p25][issi][sip]") {
    SECTION("Port 65534 with a=inactive") {
        ISSISdp sdp = fullRateOffer();
        sdp.setPort(ISSI_SDP_TYPE2_PORT);
        sdp.setInactive(true);
        REQUIRE(sdp.isType2());

        const std::string content = encoded(sdp);
        REQUIRE(content ==
            "v=0\r\n"
            "o=- 43278265 0 IN IP4 192.53.18.122\r\n"
            "s=TIA-P25-GroupCall\r\n"
            "c=IN IP4 192.53.18.122\r\n"
            "t=0 0\r\n"
            "m=audio 65534 RTP/AVP 100\r\n"
            "a=rtpmap:100 X-TIA-P25-FullRate/8000\r\n"
            "a=inactive\r\n");

        ISSISdp back = decoded(content);
        REQUIRE(back.getInactive());
        REQUIRE(back.isType2());
    }

    SECTION("Port 65534 without a=inactive and a=inactive on a Type 1 port are not Type 2") {
        ISSISdp sdp = fullRateOffer();
        sdp.setPort(ISSI_SDP_TYPE2_PORT);
        REQUIRE_FALSE(sdp.isType2());

        sdp.setPort(49298U);
        sdp.setInactive(true);
        REQUIRE_FALSE(sdp.isType2());
    }
}

TEST_CASE("ISSI SDP decodes tolerated forms", "[p25][issi][sip]") {
    SECTION("Bare LF endings, the B-2 \"a= \" spelling, padding and skipped lines") {
        ISSISdp sdp = decoded(
            "v=0\n"
            "o=-  43278265   0 IN IP4 192.53.18.122\n"
            "s=TIA-P25-GroupCall \n"
            "i=session information\n"
            "b=AS:64\n"
            "\n"
            "t=0 0\n"
            "c=IN IP4 192.53.18.122\n"
            "m=audio 49298 RTP/AVP 100\n"
            "a= rtpmap:100 X-TIA-P25-FullRate/8000\n"
            "a=sendrecv\n"
            "a=ptime:20");
        REQUIRE(sdp.getSessionName() == "TIA-P25-GroupCall");
        REQUIRE(sdp.formats()[0U].encodingName == ISSI_SDP_FULL_RATE);
        REQUIRE_FALSE(sdp.getInactive());
    }

    SECTION("A media-level c= line takes the place of a session-level one") {
        ISSISdp sdp = decoded(
            "v=0\r\n"
            "o=- 1 1 IN IP4 10.0.0.1\r\n"
            "s=TIA-P25-U2UCall\r\n"
            "c=IN IP4 10.0.0.1\r\n"
            "t=0 0\r\n"
            "m=audio 30000 RTP/AVP 100\r\n"
            "c=IN IP4 10.0.0.2\r\n"
            "a=rtpmap:100 X-TIA-P25-FullRate/8000\r\n");
        REQUIRE(sdp.getConnectionAddress() == "10.0.0.2");

        ISSISdp mediaOnly = decoded(
            "v=0\r\n"
            "o=- 1 1 IN IP4 10.0.0.1\r\n"
            "s=TIA-P25-U2UCall\r\n"
            "t=0 0\r\n"
            "m=audio 30000 RTP/AVP 100\r\n"
            "c=IN IP4 10.0.0.3\r\n");
        REQUIRE(mediaOnly.getConnectionAddress() == "10.0.0.3");
    }

    SECTION("rtpmap lines: unnamed formats, unlisted formats, channel parameters and session-level a=inactive") {
        ISSISdp sdp = decoded(
            "v=0\r\n"
            "o=- 1 1 IN IP4 10.0.0.1\r\n"
            "s=TIA-P25-GroupCall\r\n"
            "a=inactive\r\n"
            "c=IN IP4 10.0.0.1\r\n"
            "t=0 0\r\n"
            "m=audio 65534 RTP/AVP 101 100 0\r\n"
            "a=rtpmap:96 telephone-event/8000\r\n"
            "a=rtpmap:100 X-TIA-P25-FullRate/8000/1\r\n"
            "a=rtpmap:0 PCMU/8000\r\n");
        REQUIRE(sdp.formats().size() == 3U);
        REQUIRE(sdp.formats()[0U].encodingName.empty());
        REQUIRE(sdp.formats()[0U].clockRate == 0U);
        REQUIRE(sdp.formats()[1U].encodingName == ISSI_SDP_FULL_RATE);
        REQUIRE(sdp.formats()[1U].clockRate == 8000U);
        REQUIRE(sdp.formats()[2U].encodingName == "PCMU");
        REQUIRE(sdp.isType2());
    }

    SECTION("The format limit and the longest ids") {
        std::string formats;
        for (uint32_t i = 0U; i < ISSI_SDP_MAX_FORMATS; i++)
            formats += " " + std::to_string(96U + i);

        const std::string head =
            "v=0\r\n"
            "o=- 99999999999999999999 18446744073709551616 IN IP4 10.0.0.1\r\n"
            "s=TIA-P25-GroupCall\r\n"
            "c=IN IP4 10.0.0.1\r\n"
            "t=0 0\r\n";
        ISSISdp sdp = decoded(head + "m=audio 65535 RTP/AVP" + formats + "\r\n");
        REQUIRE(sdp.formats().size() == ISSI_SDP_MAX_FORMATS);
        REQUIRE(sdp.getSessionId() == "99999999999999999999");
        REQUIRE(sdp.getPort() == 65535U);

        ISSISdp refused;
        REQUIRE_FALSE(refused.decode(head + "m=audio 65535 RTP/AVP" + formats + " 127\r\n"));
    }
}

TEST_CASE("ISSI SDP refuses malformed announcements", "[p25][issi][sip]") {
    const std::string v = "v=0\r\n";
    const std::string o = "o=- 1 1 IN IP4 10.0.0.1\r\n";
    const std::string s = "s=TIA-P25-GroupCall\r\n";
    const std::string c = "c=IN IP4 10.0.0.1\r\n";
    const std::string t = "t=0 0\r\n";
    const std::string m = "m=audio 30000 RTP/AVP 100\r\n";
    const std::string a = "a=rtpmap:100 X-TIA-P25-FullRate/8000\r\n";

    const std::string malformed[] = {
        "",                                                     // empty
        o + s + c + t + m + a,                                  // no v=
        v + s + c + t + m + a,                                  // no o=
        v + o + c + t + m + a,                                  // no s=
        v + o + s + c + m + a,                                  // no t=
        v + o + s + t + m + a,                                  // no c=
        v + o + s + c + t,                                      // no m=
        "v=1\r\n" + o + s + c + t + m,                          // version 1
        v + v + o + s + c + t + m,                              // repeated v=
        v + o + o + s + c + t + m,                              // repeated o=
        v + o + s + s + c + t + m,                              // repeated s=
        v + o + "s=\r\n" + c + t + m,                           // empty session name
        v + o + s + c + t + t + m,                              // repeated t=
        v + o + s + c + c + t + m,                              // repeated session c=
        v + o + s + t + m + c + c,                              // repeated media c=
        v + o + s + c + t + m + m,                              // two media descriptions
        v + o + s + c + t + m + "o=- 2 2 IN IP4 10.0.0.1\r\n",  // origin after the media description
        v + "o=- 1 IN IP4 10.0.0.1\r\n" + s + c + t + m,        // origin with five fields
        v + "o=- x 1 IN IP4 10.0.0.1\r\n" + s + c + t + m,      // non-numeric session id
        v + "o=- 123456789012345678901 1 IN IP4 10.0.0.1\r\n" + s + c + t + m, // 21-digit session id
        v + "o=- 1 1 IN IP6 ::1\r\n" + s + c + t + m,           // IPv6 origin
        v + o + s + "c=IN IP6 ::1\r\n" + t + m,                 // IPv6 connection
        v + o + s + "c=IN IP4 224.2.1.1/127\r\n" + t + m,       // multicast connection
        v + o + s + "c=IN IP4 10.0.0\r\n" + t + m,              // three octets
        v + o + s + "c=IN IP4 10.0.0.256\r\n" + t + m,          // octet over 255
        v + o + s + "c=IN IP4 10.0.0.01\r\n" + t + m,           // leading zero
        v + o + s + "c=IN IP4 10.0.0.1.1\r\n" + t + m,          // five octets
        v + o + s + "c=IN IP4 10..0.1\r\n" + t + m,             // empty octet
        v + o + s + c + t + "m=video 30000 RTP/AVP 100\r\n",    // not audio
        v + o + s + c + t + "m=audio 30000 RTP/SAVP 100\r\n",   // not RTP/AVP
        v + o + s + c + t + "m=audio 30000 RTP/AVP\r\n",        // no formats
        v + o + s + c + t + "m=audio 65536 RTP/AVP 100\r\n",    // port over 65535
        v + o + s + c + t + "m=audio 30000/2 RTP/AVP 100\r\n",  // port count
        v + o + s + c + t + "m=audio 30000 RTP/AVP 128\r\n",    // payload type over 127
        v + o + s + c + t + "m=audio 30000 RTP/AVP 100 100\r\n", // repeated payload type
        v + o + s + c + t + m + a + a,                          // repeated rtpmap
        v + o + s + c + t + m + "a=rtpmap:100 X-TIA-P25-FullRate\r\n",         // no clock rate
        v + o + s + c + t + m + "a=rtpmap:100 X-TIA-P25-FullRate/0\r\n",       // zero clock rate
        v + o + s + c + t + m + "a=rtpmap:100 X-TIA-P25-FullRate/x\r\n",       // non-numeric clock rate
        v + o + s + c + t + m + "a=rtpmap:100 /8000\r\n",                      // empty encoding name
        v + o + s + c + t + m + "a=rtpmap:x X-TIA-P25-FullRate/8000\r\n",      // non-numeric payload type
        v + o + s + c + t + m + "a=rtpmap:100\r\n",                             // no encoding
        v + o + s + c + t + m + "x\r\n",                        // not type=value
        v + o + s + c + t + m + "a=rtp\x01map\r\n",             // control character
        v + o + s + c + t + "m=audio 30000 RTP/AVP 100\rc=IN IP4 10.0.0.2\r\n"  // bare CR
    };

    for (const std::string& content : malformed) {
        INFO(content);
        ISSISdp sdp = decoded(BACA_OLDER_RFSS);

        const char* reason = nullptr;
        REQUIRE_FALSE(sdp.decode(content, &reason));
        REQUIRE(reason != nullptr);

        // a failed decode leaves the previous announcement in place
        REQUIRE(encoded(sdp) == BACA_OLDER_RFSS);
    }
}

TEST_CASE("ISSI SDP refuses to encode invalid fields", "[p25][issi][sip]") {
    SECTION("No formats") {
        ISSISdp sdp = fullRateOffer();
        sdp.clearFormats();
        std::string content = "unchanged";
        REQUIRE_FALSE(sdp.encode(content));
        REQUIRE(content == "unchanged");
    }

    SECTION("Fields that would break their line") {
        struct Change {
            const char* what;
            void (*apply)(ISSISdp&);
        };

        const Change changes[] = {
            { "empty session id", [](ISSISdp& sdp) { sdp.setSessionId(""); } },
            { "non-numeric session id", [](ISSISdp& sdp) { sdp.setSessionId("12a"); } },
            { "21-digit version", [](ISSISdp& sdp) { sdp.setSessionVersion("123456789012345678901"); } },
            { "origin not IPv4", [](ISSISdp& sdp) { sdp.setOriginAddress("host.example"); } },
            { "connection not IPv4", [](ISSISdp& sdp) { sdp.setConnectionAddress("10.0.0.1/8"); } },
            { "empty session name", [](ISSISdp& sdp) { sdp.setSessionName(""); } },
            { "padded session name", [](ISSISdp& sdp) { sdp.setSessionName(" TIA-P25-GroupCall"); } },
            { "session name with a line", [](ISSISdp& sdp) { sdp.setSessionName("a\r\nm=audio 1 RTP/AVP 0"); } },
            { "repeated payload type", [](ISSISdp& sdp) { sdp.addFormat(100U, ISSI_SDP_IMBE); } },
            { "payload type over 127", [](ISSISdp& sdp) { sdp.addFormat(128U, ISSI_SDP_HALF_RATE); } },
            { "encoding name with a space", [](ISSISdp& sdp) { sdp.addFormat(101U, "X TIA"); } },
            { "encoding name with a slash", [](ISSISdp& sdp) { sdp.addFormat(101U, "X/TIA"); } },
            { "empty encoding name", [](ISSISdp& sdp) { sdp.addFormat(101U, ""); } },
            { "zero clock rate", [](ISSISdp& sdp) { sdp.addFormat(101U, ISSI_SDP_HALF_RATE, 0U); } },
            { "too many formats", [](ISSISdp& sdp) {
                for (uint8_t pt = 0U; pt < ISSI_SDP_MAX_FORMATS; pt++)
                    sdp.addFormat(pt, "X");
            } }
        };

        for (const Change& change : changes) {
            INFO(change.what);
            ISSISdp sdp = fullRateOffer();
            change.apply(sdp);

            std::string content = "unchanged";
            REQUIRE_FALSE(sdp.encode(content));
            REQUIRE(content == "unchanged");
        }
    }
}

TEST_CASE("ISSI SDP IPv4 addresses", "[p25][issi][sip]") {
    REQUIRE(ISSISdp::isIPv4Address("0.0.0.0"));
    REQUIRE(ISSISdp::isIPv4Address("255.255.255.255"));
    REQUIRE(ISSISdp::isIPv4Address("192.168.0.11"));
    REQUIRE_FALSE(ISSISdp::isIPv4Address(""));
    REQUIRE_FALSE(ISSISdp::isIPv4Address("."));
    REQUIRE_FALSE(ISSISdp::isIPv4Address("1.2.3.4."));
    REQUIRE_FALSE(ISSISdp::isIPv4Address(".1.2.3.4"));
    REQUIRE_FALSE(ISSISdp::isIPv4Address("1.2.3.04"));
    REQUIRE_FALSE(ISSISdp::isIPv4Address("1.2.3.1000"));
    REQUIRE_FALSE(ISSISdp::isIPv4Address("1.2.3.-1"));
    REQUIRE_FALSE(ISSISdp::isIPv4Address("1.2.3.4 "));
}
