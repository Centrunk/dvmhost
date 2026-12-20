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
#include "common/p25/issi/SIPDialog.h"
#include "common/p25/issi/SIPMessage.h"
#include "common/p25/issi/SIPTimers.h"
#include "common/p25/issi/SIPTransactionLayer.h"

#include <catch2/catch_test_macros.hpp>

#include <map>
#include <set>
#include <string>
#include <vector>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// Dialog rules are RFC 3261 12 and 13.2.2.4, with TIA-102.BACA-B 6.4.2 for early dialogs. Header values and their
// order come from the TIA-102.CACC unit to unit examples. Those examples reuse Call-IDs and tags across flows and
// do not form one consistent dialog, so each test builds the dialog the example message implies.

namespace
{
    // TIA-102.CACC unit to unit INVITE, called home RFSS to called serving RFSS
    const char CACC_INVITE[] =
        "INVITE sip:00002002000011@02.002.00002.p25dr;user=TIA-P25-SU SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 03.003.00003.p25dr;branch=z9hG4bK89a7\r\n"
        "Route: <sip:TIA-P25-U2Udest@02.002.00002.p25dr;lr>\r\n"
        "Record-Route: <sip:TIA-P25-U2Uorig@03.003.00003.p25dr;lr>\r\n"
        "Max-Forwards: 70\r\n"
        "From: <sip:00003003000012@p25dr;user=TIA-P25-SU>;tag=a2c65486\r\n"
        "To: <sip:00002002000011@p25dr;user=TIA-P25-SU>\r\n"
        "Call-ID: 2-68442@192.168.0.2\r\n"
        "CSeq: 32 INVITE\r\n"
        "Contact: <sip:00003003000012@04.004.00004.p25dr;user=TIA-P25-SU>\r\n"
        "Priority: 8;a\r\n"
        "Allow: ACK, BYE, CANCEL, INVITE, REGISTER\r\n"
        "Content-Length: 0\r\n"
        "\r\n";

    // TIA-102.CACC unit to unit BYE, byte for byte
    const char CACC_BYE[] =
        "BYE sip:00002002000012@p25dr;user=TIA-P25-SU SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 02.002.00002.p25dr;branch=z9hG4bK89a7\r\n"
        "Max-Forwards: 70\r\n"
        "From: <sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c36599\r\n"
        "To: <sip:00002002000012@p25dr;user=TIA-P25-SU>;tag=a2c68701\r\n"
        "Call-ID: 2-68442@192.168.0.2\r\n"
        "CSeq: 21 BYE\r\n"
        "Content-Length: 0\r\n"
        "\r\n";

    /* Decodes a message. */
    SIPMessage decode(const std::string& text)
    {
        SIPMessage message;
        REQUIRE(message.decode((const uint8_t*)text.data(), (uint32_t)text.length()));
        return message;
    }

    /* Builds the INVITE the CACC BYE's sender would have sent: the BYE's From, To and Call-ID, CSeq 20. */
    SIPMessage callingInvite(uint32_t cseq = 20U)
    {
        SIPMessage invite = SIPMessage::request("INVITE", "sip:00002002000012@p25dr;user=TIA-P25-SU");
        invite.addHeader("Via", "SIP/2.0/UDP 02.002.00002.p25dr;branch=z9hG4bK0001");
        invite.addHeader("Max-Forwards", "70");
        invite.addHeader("From", "<sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c36599");
        invite.addHeader("To", "<sip:00002002000012@p25dr;user=TIA-P25-SU>");
        invite.addHeader("Call-ID", "2-68442@192.168.0.2");
        invite.addHeader("CSeq", std::to_string(cseq) + " INVITE");
        invite.addHeader("Contact", "<sip:00002002000011@02.002.00002.p25dr;user=TIA-P25-SU>");
        return invite;
    }

    /* Builds a response to callingInvite(). */
    SIPMessage answer(uint16_t status, const std::string& reason, const std::string& toTag,
        const std::vector<std::string>& recordRoute = std::vector<std::string>(), const std::string& contact = "")
    {
        SIPMessage response = SIPMessage::response(status, reason);
        response.addHeader("Via", "SIP/2.0/UDP 02.002.00002.p25dr;branch=z9hG4bK0001");
        for (const std::string& route : recordRoute)
            response.addHeader("Record-Route", route);
        response.addHeader("From", "<sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c36599");
        response.addHeader("To", "<sip:00002002000012@p25dr;user=TIA-P25-SU>" +
            (toTag.empty() ? std::string() : (";tag=" + toTag)));
        response.addHeader("Call-ID", "2-68442@192.168.0.2");
        response.addHeader("CSeq", "20 INVITE");
        if (!contact.empty())
            response.addHeader("Contact", contact);
        return response;
    }

    /* Builds a request within the CACC INVITE's dialog, as the remote end would send it. */
    SIPMessage inDialog(const std::string& method, uint32_t cseq, const std::string& contact = "")
    {
        SIPMessage request = SIPMessage::request(method, "sip:00002002000011@p25dr;user=TIA-P25-SU");
        request.addHeader("Via", "SIP/2.0/UDP 03.003.00003.p25dr;branch=z9hG4bK" + std::to_string(cseq));
        request.addHeader("From", "<sip:00003003000012@p25dr;user=TIA-P25-SU>;tag=a2c65486");
        request.addHeader("To", "<sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=b001");
        request.addHeader("Call-ID", "2-68442@192.168.0.2");
        request.addHeader("CSeq", std::to_string(cseq) + " " + method);
        if (!contact.empty())
            request.addHeader("Contact", contact);
        return request;
    }

    /* Encodes a message. */
    std::string encoded(const SIPMessage& message)
    {
        std::string text;
        REQUIRE(message.encode(text));
        return text;
    }
} // namespace

TEST_CASE("ISSI SIP dialog IDs follow RFC 3261 12", "[p25][issi][sip]")
{
    SECTION("a request and its response name the dialog from each end") {
        SIPMessage invite = decode(CACC_INVITE);
        SIPDialogId request;
        REQUIRE(SIPDialogId::ofRequest(invite, request));
        REQUIRE(request.getCallId() == "2-68442@192.168.0.2");
        REQUIRE(request.getLocalTag().empty());
        REQUIRE(request.getRemoteTag() == "a2c65486");

        SIPDialogId response;
        REQUIRE(SIPDialogId::ofResponse(answer(200U, "OK", "a2c68701"), response));
        REQUIRE(response.getLocalTag() == "a2c36599");
        REQUIRE(response.getRemoteTag() == "a2c68701");
    }

    SECTION("tags compare case-insensitively, Call-IDs byte for byte") {
        REQUIRE(SIPDialogId("c@p25dr", "ABC", "x") == SIPDialogId("c@p25dr", "abc", "X"));
        REQUIRE(SIPDialogId("C@p25dr", "abc", "x") != SIPDialogId("c@p25dr", "abc", "x"));
        REQUIRE(SIPDialogId("c@p25dr", "abc", "") != SIPDialogId("c@p25dr", "abc", "x"));

        std::map<SIPDialogId, int> dialogs;
        dialogs[SIPDialogId("c@p25dr", "a", "b")] = 1;
        dialogs[SIPDialogId("c@p25dr", "b", "a")] = 2;
        dialogs[SIPDialogId("d@p25dr", "a", "b")] = 3;
        REQUIRE(dialogs.size() == 3U);
        REQUIRE(dialogs[SIPDialogId("c@p25dr", "A", "B")] == 1);
    }

    SECTION("messages without the dialog headers name no dialog") {
        SIPMessage bare = SIPMessage::request("BYE", "sip:p25dr");
        bare.addHeader("From", "<sip:a@p25dr>;tag=1");
        bare.addHeader("To", "<sip:b@p25dr>;tag=2");
        SIPDialogId id("unchanged", "", "");
        REQUIRE_FALSE(SIPDialogId::ofRequest(bare, id));

        bare.addHeader("Call-ID", "");
        REQUIRE_FALSE(SIPDialogId::ofRequest(bare, id));
        REQUIRE(id.getCallId() == "unchanged");
    }

    SECTION("tags are split from From and To values, never from inside the URI") {
        std::string untagged;
        std::string tag;
        REQUIRE(SIPDialog::splitTag("<sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=a2c36599", untagged, tag));
        REQUIRE(untagged == "<sip:00002002000011@p25dr;user=TIA-P25-SU>");
        REQUIRE(tag == "a2c36599");

        REQUIRE(SIPDialog::splitTag("<sip:a@p25dr>;x=1 ; TAG = 7f ;y=2", untagged, tag));
        REQUIRE(untagged == "<sip:a@p25dr>;x=1 ;y=2");
        REQUIRE(tag == "7f");

        REQUIRE(SIPDialog::splitTag("sip:a@p25dr;user=TIA-P25-SU;tag=9", untagged, tag));
        REQUIRE(untagged == "sip:a@p25dr;user=TIA-P25-SU");
        REQUIRE(tag == "9");

        REQUIRE_FALSE(SIPDialog::splitTag("<sip:a@p25dr;tag=inner>", untagged, tag));
        REQUIRE(untagged == "<sip:a@p25dr;tag=inner>");
        REQUIRE(tag.empty());

        REQUIRE_FALSE(SIPDialog::splitTag(" <sip:a@p25dr>;tagx=1 ", untagged, tag));
        REQUIRE(untagged == "<sip:a@p25dr>;tagx=1");
    }
}

TEST_CASE("ISSI SIP dialogs of a UAC follow RFC 3261 12.1.2", "[p25][issi][sip]")
{
    SECTION("a 2xx creates a confirmed dialog whose BYE is the TIA-102.CACC form") {
        SIPDialog dialog;
        REQUIRE(SIPDialog::forUac(callingInvite(), answer(200U, "OK", "a2c68701"), dialog));
        REQUIRE(dialog.getConfirmed());
        REQUIRE(dialog.getCallId() == "2-68442@192.168.0.2");
        REQUIRE(dialog.getLocalTag() == "a2c36599");
        REQUIRE(dialog.getRemoteTag() == "a2c68701");
        REQUIRE(dialog.getLocalCSeq() == 20U);
        REQUIRE(dialog.routeSet().empty());

        SIPMessage bye;
        REQUIRE(dialog.makeRequest("BYE", "sip:00002002000012@p25dr;user=TIA-P25-SU",
            "SIP/2.0/UDP 02.002.00002.p25dr;branch=z9hG4bK89a7", bye));
        REQUIRE(encoded(bye) == CACC_BYE);
        REQUIRE(dialog.getLocalCSeq() == 21U);

        // the next request takes the next number
        SIPMessage again;
        REQUIRE(dialog.makeRequest("INVITE", "sip:00002002000012@p25dr;user=TIA-P25-SU",
            "SIP/2.0/UDP 02.002.00002.p25dr;branch=z9hG4bK2", again));
        REQUIRE(*again.getHeader("CSeq") == "22 INVITE");
    }

    SECTION("the route set is the response's Record-Route reversed, and the Contact the remote target") {
        const std::vector<std::string> recordRoute = { "<sip:TIA-P25-U2Udest@03.003.00003.p25dr;lr>",
            "<sip:TIA-P25-U2Uorig@02.002.00002.p25dr;lr>" };
        SIPDialog dialog;
        REQUIRE(SIPDialog::forUac(callingInvite(), answer(200U, "OK", "a2c68701", recordRoute,
            "<sip:00002002000012@01.001.00001.p25dr;user=TIA-P25-SU>"), dialog));

        const std::vector<std::string> expected = { recordRoute[1U], recordRoute[0U] };
        REQUIRE(dialog.routeSet() == expected);
        REQUIRE(dialog.getRemoteTarget() == "<sip:00002002000012@01.001.00001.p25dr;user=TIA-P25-SU>");

        SIPMessage bye;
        REQUIRE(dialog.makeRequest("BYE", "sip:00002002000012@p25dr;user=TIA-P25-SU",
            "SIP/2.0/UDP 02.002.00002.p25dr;branch=z9hG4bK3", bye));
        REQUIRE(bye.getHeaders("Route") == expected);

        // the ACK for the 2xx carries the INVITE's number, the route set, and leaves the local number alone
        SIPMessage ack;
        REQUIRE(dialog.makeAck("sip:00002002000012@p25dr;user=TIA-P25-SU",
            "SIP/2.0/UDP 02.002.00002.p25dr;branch=z9hG4bK4", 20U, ack));
        REQUIRE(ack.getMethod() == "ACK");
        REQUIRE(*ack.getHeader("CSeq") == "20 ACK");
        REQUIRE(ack.getHeaders("Route") == expected);
        REQUIRE(*ack.getHeader("To") == "<sip:00002002000012@p25dr;user=TIA-P25-SU>;tag=a2c68701");
        REQUIRE(*ack.getHeader("Max-Forwards") == "70");
        REQUIRE(dialog.getLocalCSeq() == 21U);
    }

    SECTION("a provisional response creates an early dialog (TIA-102.BACA-B 6.4.2)") {
        SIPDialog ringing;
        REQUIRE(SIPDialog::forUac(callingInvite(), answer(180U, "Ringing", "a2c68701"), ringing));
        REQUIRE_FALSE(ringing.getConfirmed());

        // a 100 (Trying) with a To tag lets the originating RFSS end the setup with BYE
        SIPDialog trying;
        REQUIRE(SIPDialog::forUac(callingInvite(), answer(100U, "Trying", "a2c68701"), trying));
        REQUIRE_FALSE(trying.getConfirmed());

        // a 101-199 response without a tag has the null remote tag (RFC 3261 12.1.2)
        SIPDialog untagged;
        REQUIRE(SIPDialog::forUac(callingInvite(), answer(183U, "Session Progress", ""), untagged));
        REQUIRE(untagged.getRemoteTag().empty());
        SIPMessage bye;
        REQUIRE(untagged.makeRequest("BYE", "sip:00002002000012@p25dr;user=TIA-P25-SU",
            "SIP/2.0/UDP 02.002.00002.p25dr;branch=z9hG4bK5", bye));
        REQUIRE(*bye.getHeader("To") == "<sip:00002002000012@p25dr;user=TIA-P25-SU>");
    }

    SECTION("the 2xx confirming an early dialog sets its route set and target again") {
        SIPDialog dialog;
        REQUIRE(SIPDialog::forUac(callingInvite(), answer(180U, "Ringing", "a2c68701",
            { "<sip:TIA-P25-U2Udest@09.009.00009.p25dr;lr>" }, "<sip:early@p25dr>"), dialog));
        REQUIRE(dialog.routeSet().size() == 1U);

        REQUIRE_FALSE(dialog.updateFromResponse(answer(183U, "Session Progress", "a2c68701")));
        REQUIRE(dialog.updateFromResponse(answer(200U, "OK", "a2c68701",
            { "<sip:TIA-P25-U2Udest@03.003.00003.p25dr;lr>", "<sip:TIA-P25-U2Uorig@02.002.00002.p25dr;lr>" },
            "<sip:final@p25dr>")));
        REQUIRE(dialog.getConfirmed());
        const std::vector<std::string> expected = { "<sip:TIA-P25-U2Uorig@02.002.00002.p25dr;lr>",
            "<sip:TIA-P25-U2Udest@03.003.00003.p25dr;lr>" };
        REQUIRE(dialog.routeSet() == expected);
        REQUIRE(dialog.getRemoteTarget() == "<sip:final@p25dr>");

        // a 2xx to a target refresh replaces the target only, and only when it carries a Contact
        REQUIRE(dialog.updateFromResponse(answer(200U, "OK", "a2c68701", {}, "<sip:refreshed@p25dr>")));
        REQUIRE(dialog.getRemoteTarget() == "<sip:refreshed@p25dr>");
        REQUIRE(dialog.routeSet() == expected);
        REQUIRE_FALSE(dialog.updateFromResponse(answer(200U, "OK", "a2c68701")));
        REQUIRE(dialog.getRemoteTarget() == "<sip:refreshed@p25dr>");
    }

    SECTION("responses that create no dialog are refused") {
        SIPDialog dialog;
        REQUIRE_FALSE(SIPDialog::forUac(callingInvite(), answer(100U, "Trying", ""), dialog));
        REQUIRE_FALSE(SIPDialog::forUac(callingInvite(), answer(302U, "Moved Temporarily", "a"), dialog));
        REQUIRE_FALSE(SIPDialog::forUac(callingInvite(), answer(486U, "Busy Here", "a"), dialog));
        REQUIRE_FALSE(SIPDialog::forUac(answer(200U, "OK", "a"), answer(200U, "OK", "a"), dialog));
        REQUIRE_FALSE(SIPDialog::forUac(callingInvite(), callingInvite(), dialog));

        SIPMessage otherCall = answer(200U, "OK", "a");
        otherCall.removeHeaders("Call-ID");
        otherCall.addHeader("Call-ID", "2-68443@192.168.0.2");
        REQUIRE_FALSE(SIPDialog::forUac(callingInvite(), otherCall, dialog));

        SIPMessage noCSeq = callingInvite();
        noCSeq.removeHeaders("CSeq");
        REQUIRE_FALSE(SIPDialog::forUac(noCSeq, answer(200U, "OK", "a"), dialog));

        // a refused call leaves the dialog empty, and an empty dialog builds nothing
        SIPMessage bye;
        REQUIRE_FALSE(dialog.makeRequest("BYE", "sip:p25dr", "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK1", bye));
        REQUIRE_FALSE(dialog.makeAck("sip:p25dr", "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK1", 1U, bye));
        REQUIRE_FALSE(dialog.updateFromResponse(answer(200U, "OK", "a")));
        REQUIRE_FALSE(dialog.receiveRequest(inDialog("BYE", 1U)));
    }

    SECTION("ACK and CANCEL are not built as dialog requests, and the sequence number stops below 2^31") {
        SIPDialog dialog;
        REQUIRE(SIPDialog::forUac(callingInvite(0x7FFFFFFEU), answer(200U, "OK", "a2c68701"), dialog));

        SIPMessage request;
        REQUIRE_FALSE(dialog.makeRequest("ACK", "sip:p25dr", "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK1",
            request));
        REQUIRE_FALSE(dialog.makeRequest("CANCEL", "sip:p25dr", "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK1",
            request));

        REQUIRE(dialog.makeRequest("BYE", "sip:p25dr", "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK1", request));
        REQUIRE(*request.getHeader("CSeq") == "2147483647 BYE");
        REQUIRE_FALSE(dialog.makeRequest("BYE", "sip:p25dr", "SIP/2.0/UDP 01.001.00001.p25dr;branch=z9hG4bK2",
            request));
        REQUIRE(dialog.getLocalCSeq() == 0x7FFFFFFFU);
    }
}

TEST_CASE("ISSI SIP dialogs of a UAS follow RFC 3261 12.1.1 and 12.2.2", "[p25][issi][sip]")
{
    SECTION("a received INVITE creates the dialog, and our BYE reverses its From and To") {
        SIPDialog dialog;
        REQUIRE(SIPDialog::forUas(decode(CACC_INVITE), "b001", dialog));
        REQUIRE_FALSE(dialog.getConfirmed());
        REQUIRE(dialog.getLocalTag() == "b001");
        REQUIRE(dialog.getRemoteTag() == "a2c65486");
        REQUIRE(dialog.getRemoteCSeq() == 32U);
        REQUIRE(dialog.getLocalCSeq() == 0U);
        REQUIRE(dialog.getRemoteTarget() == "<sip:00003003000012@04.004.00004.p25dr;user=TIA-P25-SU>");

        // the UAS keeps the Record-Route set in order
        const std::vector<std::string> expected = { "<sip:TIA-P25-U2Uorig@03.003.00003.p25dr;lr>" };
        REQUIRE(dialog.routeSet() == expected);

        dialog.confirm();
        REQUIRE(dialog.getConfirmed());

        // the dialog ID matches the remote end's later requests
        SIPDialogId id;
        REQUIRE(SIPDialogId::ofRequest(inDialog("BYE", 33U), id));
        REQUIRE(id == dialog.id());

        SIPMessage bye;
        REQUIRE(dialog.makeRequest("BYE", "sip:00003003000012@p25dr;user=TIA-P25-SU",
            "SIP/2.0/UDP 02.002.00002.p25dr;branch=z9hG4bK6", bye));
        const std::string expectedBye =
            "BYE sip:00003003000012@p25dr;user=TIA-P25-SU SIP/2.0\r\n"
            "Via: SIP/2.0/UDP 02.002.00002.p25dr;branch=z9hG4bK6\r\n"
            "Max-Forwards: 70\r\n"
            "Route: <sip:TIA-P25-U2Uorig@03.003.00003.p25dr;lr>\r\n"
            "From: <sip:00002002000011@p25dr;user=TIA-P25-SU>;tag=b001\r\n"
            "To: <sip:00003003000012@p25dr;user=TIA-P25-SU>;tag=a2c65486\r\n"
            "Call-ID: 2-68442@192.168.0.2\r\n"
            "CSeq: 1 BYE\r\n"
            "Content-Length: 0\r\n"
            "\r\n";
        REQUIRE(encoded(bye) == expectedBye);

        // and the ID our response carries is the one the remote end's responses come back with
        SIPDialogId fromResponse;
        SIPMessage response = SIPTransactionLayer::makeResponse(bye, 200U, "OK");
        REQUIRE(SIPDialogId::ofResponse(response, fromResponse));
        REQUIRE(fromResponse == dialog.id());
    }

    SECTION("an ACK acknowledges the INVITE whose CSeq number it carries") {
        SIPDialog dialog;
        REQUIRE(SIPDialog::forUas(decode(CACC_INVITE), "b001", dialog));
        REQUIRE(dialog.acknowledges(inDialog("ACK", 32U)));
        REQUIRE_FALSE(dialog.acknowledges(inDialog("ACK", 31U)));
        REQUIRE_FALSE(dialog.acknowledges(inDialog("BYE", 32U)));

        // a re-INVITE becomes the INVITE the next ACK acknowledges, and refreshes the target
        REQUIRE(dialog.receiveRequest(inDialog("INVITE", 40U, "<sip:refreshed@p25dr>")));
        REQUIRE(dialog.acknowledges(inDialog("ACK", 40U)));
        REQUIRE_FALSE(dialog.acknowledges(inDialog("ACK", 32U)));
        REQUIRE(dialog.getRemoteTarget() == "<sip:refreshed@p25dr>");

        // a dialog made from a request other than INVITE acknowledges nothing
        SIPDialog other;
        REQUIRE(SIPDialog::forUas(inDialog("MESSAGE", 5U), "b002", other));
        REQUIRE_FALSE(other.acknowledges(inDialog("ACK", 5U)));
    }

    SECTION("requests out of order are refused and change nothing") {
        SIPDialog dialog;
        REQUIRE(SIPDialog::forUas(decode(CACC_INVITE), "b001", dialog));

        REQUIRE(dialog.receiveRequest(inDialog("BYE", 35U)));
        REQUIRE(dialog.getRemoteCSeq() == 35U);

        // a gap is not an error, an equal number is in order, a lower one is not
        REQUIRE(dialog.receiveRequest(inDialog("BYE", 35U)));
        REQUIRE_FALSE(dialog.receiveRequest(inDialog("INVITE", 34U, "<sip:late@p25dr>")));
        REQUIRE(dialog.getRemoteCSeq() == 35U);
        REQUIRE(dialog.getRemoteTarget() == "<sip:00003003000012@04.004.00004.p25dr;user=TIA-P25-SU>");
        REQUIRE(dialog.acknowledges(inDialog("ACK", 32U)));

        // ACK and CANCEL carry an earlier number and are not checked
        REQUIRE(dialog.receiveRequest(inDialog("ACK", 32U)));
        REQUIRE(dialog.receiveRequest(inDialog("CANCEL", 32U)));
        REQUIRE(dialog.getRemoteCSeq() == 35U);

        SIPMessage noCSeq = inDialog("BYE", 36U);
        noCSeq.removeHeaders("CSeq");
        REQUIRE_FALSE(dialog.receiveRequest(noCSeq));
    }

    SECTION("requests that create no dialog, or a tag that is not a token, are refused") {
        SIPDialog dialog;
        REQUIRE_FALSE(SIPDialog::forUas(decode(CACC_INVITE), "", dialog));
        REQUIRE_FALSE(SIPDialog::forUas(decode(CACC_INVITE), "b 001", dialog));
        REQUIRE_FALSE(SIPDialog::forUas(answer(200U, "OK", "a"), "b001", dialog));

        SIPMessage noCallId = decode(CACC_INVITE);
        noCallId.removeHeaders("Call-ID");
        REQUIRE_FALSE(SIPDialog::forUas(noCallId, "b001", dialog));

        SIPMessage noCSeq = decode(CACC_INVITE);
        noCSeq.removeHeaders("CSeq");
        REQUIRE_FALSE(SIPDialog::forUas(noCSeq, "b001", dialog));
        REQUIRE(dialog.getCallId().empty());
    }
}

TEST_CASE("ISSI SIP CANCEL requests follow RFC 3261 9.1", "[p25][issi][sip]")
{
    SECTION("a CANCEL copies the INVITE's Request-URI, top Via, Route, From, To, Call-ID and CSeq number") {
        SIPMessage invite = decode(CACC_INVITE);
        invite.addHeader("Via", "SIP/2.0/UDP 05.005.00005.p25dr;branch=z9hG4bKlower");

        SIPMessage cancel;
        REQUIRE(SIPDialog::makeCancel(invite, cancel));
        const std::string expected =
            "CANCEL sip:00002002000011@02.002.00002.p25dr;user=TIA-P25-SU SIP/2.0\r\n"
            "Via: SIP/2.0/UDP 03.003.00003.p25dr;branch=z9hG4bK89a7\r\n"
            "Max-Forwards: 70\r\n"
            "Route: <sip:TIA-P25-U2Udest@02.002.00002.p25dr;lr>\r\n"
            "From: <sip:00003003000012@p25dr;user=TIA-P25-SU>;tag=a2c65486\r\n"
            "To: <sip:00002002000011@p25dr;user=TIA-P25-SU>\r\n"
            "Call-ID: 2-68442@192.168.0.2\r\n"
            "CSeq: 32 CANCEL\r\n"
            "Content-Length: 0\r\n"
            "\r\n";
        REQUIRE(encoded(cancel) == expected);
    }

    SECTION("only a request with what the CANCEL copies can be cancelled") {
        SIPMessage cancel;
        REQUIRE_FALSE(SIPDialog::makeCancel(answer(200U, "OK", "a"), cancel));
        REQUIRE_FALSE(SIPDialog::makeCancel(inDialog("ACK", 1U), cancel));
        REQUIRE_FALSE(SIPDialog::makeCancel(inDialog("CANCEL", 1U), cancel));

        const char* const required[] = { "Via", "From", "To", "Call-ID", "CSeq" };
        for (const char* name : required) {
            INFO(name);
            SIPMessage invite = decode(CACC_INVITE);
            invite.removeHeaders(name);
            REQUIRE_FALSE(SIPDialog::makeCancel(invite, cancel));
        }
    }
}

TEST_CASE("ISSI SIP tags and Call-IDs are random", "[p25][issi][sip]")
{
    SIPTransactionLayer layer(SIPTimers(), nullptr, nullptr);
    std::set<std::string> tags;
    std::set<std::string> callIds;
    for (uint32_t i = 0U; i < 256U; i++) {
        const std::string tag = layer.newTag();
        REQUIRE(tag.length() == 16U);
        REQUIRE(tag.find_first_not_of("0123456789abcdef") == std::string::npos);
        REQUIRE(SIPMessage::isToken(tag));
        tags.insert(tag);

        const std::string callId = layer.newCallId();
        REQUIRE(callId.length() == 32U + 6U);
        REQUIRE(callId.compare(32U, 6U, "@p25dr") == 0);
        callIds.insert(callId);
    }

    REQUIRE(tags.size() == 256U);
    REQUIRE(callIds.size() == 256U);
}
