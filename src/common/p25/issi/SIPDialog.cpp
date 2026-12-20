// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/SIPDialog.h"
#include "common/p25/issi/ISSIDefines.h"
#include "common/p25/issi/SIPHeaderFields.h"
#include "common/Utils.h"

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

namespace
{
    // the CSeq sequence number is below 2^31 (RFC 3261 8.1.1.5)
    const uint32_t CSEQ_MAX = 0x7FFFFFFFU;

    /* Removes leading and trailing spaces and horizontal tabs. */
    std::string trim(const std::string& text)
    {
        size_t start = text.find_first_not_of(" \t");
        if (start == std::string::npos)
            return std::string();

        size_t end = text.find_last_not_of(" \t");
        return text.substr(start, end - start + 1U);
    }

    /* Reads the Call-ID, From tag and To tag of a message. */
    bool readIdentity(const SIPMessage& message, std::string& callId, std::string& fromTag, std::string& toTag)
    {
        const std::string* id = message.getHeader("Call-ID");
        const std::string* from = message.getHeader("From");
        const std::string* to = message.getHeader("To");
        if (id == nullptr || id->empty() || from == nullptr || to == nullptr)
            return false;

        std::string untagged;
        callId = *id;
        SIPDialog::splitTag(*from, untagged, fromTag);
        SIPDialog::splitTag(*to, untagged, toTag);
        return true;
    }

    /* Reads the CSeq of a message. */
    bool readCSeq(const SIPMessage& message, SIPCSeq& cseq)
    {
        const std::string* value = message.getHeader("CSeq");
        return value != nullptr && cseq.decode(*value);
    }

    /* Gets the first Contact value of a message, or an empty string. */
    std::string firstContact(const SIPMessage& message)
    {
        const std::string* contact = message.getHeader("Contact");
        return (contact != nullptr) ? *contact : std::string();
    }
} // namespace

// ---------------------------------------------------------------------------
//  SIPDialogId Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPDialogId class, with an empty Call-ID and null tags. */

SIPDialogId::SIPDialogId() :
    m_callId(),
    m_localTag(),
    m_remoteTag()
{
    /* stub */
}

/* Initializes a new instance of the SIPDialogId class. */

SIPDialogId::SIPDialogId(const std::string& callId, const std::string& localTag, const std::string& remoteTag) :
    m_callId(callId),
    m_localTag(strtolower(localTag)),
    m_remoteTag(strtolower(remoteTag))
{
    /* stub */
}

/* Makes the dialog ID of a received request, as the receiver sees it. */

bool SIPDialogId::ofRequest(const SIPMessage& request, SIPDialogId& id)
{
    std::string callId;
    std::string fromTag;
    std::string toTag;
    if (!readIdentity(request, callId, fromTag, toTag))
        return false;

    id = SIPDialogId(callId, toTag, fromTag);
    return true;
}

/* Makes the dialog ID of a received response, as its requester sees it. */

bool SIPDialogId::ofResponse(const SIPMessage& response, SIPDialogId& id)
{
    std::string callId;
    std::string fromTag;
    std::string toTag;
    if (!readIdentity(response, callId, fromTag, toTag))
        return false;

    id = SIPDialogId(callId, fromTag, toTag);
    return true;
}

/* Tests whether two IDs name the same dialog. */

bool SIPDialogId::operator==(const SIPDialogId& id) const
{
    return m_callId == id.m_callId && m_localTag == id.m_localTag && m_remoteTag == id.m_remoteTag;
}

/* Tests whether two IDs name different dialogs. */

bool SIPDialogId::operator!=(const SIPDialogId& id) const
{
    return !(*this == id);
}

/* Orders IDs. */

bool SIPDialogId::operator<(const SIPDialogId& id) const
{
    if (m_callId != id.m_callId)
        return m_callId < id.m_callId;
    if (m_localTag != id.m_localTag)
        return m_localTag < id.m_localTag;

    return m_remoteTag < id.m_remoteTag;
}

// ---------------------------------------------------------------------------
//  SIPDialog Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPDialog class, an empty dialog. */

SIPDialog::SIPDialog() :
    m_callId(),
    m_localTag(),
    m_remoteTag(),
    m_localUri(),
    m_remoteUri(),
    m_remoteTarget(),
    m_localCSeq(0U),
    m_remoteCSeq(0U),
    m_confirmed(false),
    m_routeSet(),
    m_inviteCSeq(0U),
    m_invited(false),
    m_created(false)
{
    /* stub */
}

/* Creates the dialog of a UAC from a response to its request. */

bool SIPDialog::forUac(const SIPMessage& request, const SIPMessage& response, SIPDialog& dialog)
{
    if (!request.isRequest() || response.isRequest())
        return false;

    std::string callId;
    std::string fromTag;
    std::string toTag;
    std::string unused;
    if (!readIdentity(request, callId, fromTag, unused))
        return false;

    std::string responseCallId;
    std::string remoteTag;
    if (!readIdentity(response, responseCallId, unused, remoteTag) || responseCallId != callId)
        return false;

    // A 101-199 or 2xx response establishes a dialog (RFC 3261 12.1); the ISSI also lets a 100 (Trying) with a To
    // tag start one, since BYE may then end the setup (TIA-102.BACA-B 6.4.2).
    uint16_t status = response.getStatusCode();
    bool provisional = status >= 101U && status <= 199U;
    bool trying = status == 100U && !remoteTag.empty();
    bool success = status >= 200U && status <= 299U;
    if (!provisional && !trying && !success)
        return false;

    SIPCSeq cseq;
    if (!readCSeq(request, cseq))
        return false;

    SIPDialog made;
    made.m_callId = callId;
    made.m_localTag = fromTag;
    made.m_remoteTag = remoteTag;
    splitTag(*request.getHeader("From"), made.m_localUri, unused);
    splitTag(*request.getHeader("To"), made.m_remoteUri, unused);
    made.m_remoteTarget = firstContact(response);
    made.m_localCSeq = cseq.getNumber();
    made.m_confirmed = success;

    // the UAC takes the Record-Route set of the response in reverse order (RFC 3261 12.1.2)
    std::vector<std::string> recordRoute = response.getHeaders("Record-Route");
    made.m_routeSet.assign(recordRoute.rbegin(), recordRoute.rend());

    made.m_created = true;
    dialog = made;
    return true;
}

/* Creates the dialog of a UAS from a received request. */

bool SIPDialog::forUas(const SIPMessage& request, const std::string& localTag, SIPDialog& dialog)
{
    if (!request.isRequest() || localTag.empty() || !SIPMessage::isToken(localTag))
        return false;

    std::string callId;
    std::string fromTag;
    std::string toTag;
    if (!readIdentity(request, callId, fromTag, toTag))
        return false;

    SIPCSeq cseq;
    if (!readCSeq(request, cseq))
        return false;

    std::string unused;
    SIPDialog made;
    made.m_callId = callId;
    made.m_localTag = localTag;
    made.m_remoteTag = fromTag;
    splitTag(*request.getHeader("To"), made.m_localUri, unused);
    splitTag(*request.getHeader("From"), made.m_remoteUri, unused);
    made.m_remoteTarget = firstContact(request);
    made.m_remoteCSeq = cseq.getNumber();

    if (request.getMethod() == ISSI_SIP_INVITE) {
        made.m_inviteCSeq = cseq.getNumber();
        made.m_invited = true;
    }

    // the UAS takes the Record-Route set of the request in order (RFC 3261 12.1.1)
    made.m_routeSet = request.getHeaders("Record-Route");

    made.m_created = true;
    dialog = made;
    return true;
}

/* Updates a UAC dialog from a later response. */

bool SIPDialog::updateFromResponse(const SIPMessage& response)
{
    if (!m_created || response.isRequest())
        return false;

    uint16_t status = response.getStatusCode();
    if (status < 200U || status > 299U)
        return false;

    std::string contact = firstContact(response);
    if (m_confirmed) {
        // a 2xx to a target refresh replaces the remote target, when it names one (RFC 3261 12.2.1.2)
        if (contact.empty())
            return false;

        m_remoteTarget = contact;
        return true;
    }

    // the 2xx that confirms an early dialog sets its route set and remote target again (RFC 3261 12.1.2)
    std::vector<std::string> recordRoute = response.getHeaders("Record-Route");
    m_routeSet.assign(recordRoute.rbegin(), recordRoute.rend());
    m_remoteTarget = contact;
    m_confirmed = true;
    return true;
}

/* Processes a request received within the dialog. */

bool SIPDialog::receiveRequest(const SIPMessage& request)
{
    if (!m_created || !request.isRequest())
        return false;

    SIPCSeq cseq;
    if (!readCSeq(request, cseq))
        return false;

    // an ACK or CANCEL carries the number of the request it acknowledges or cancels (RFC 3261 12.2.1.1)
    const std::string& method = request.getMethod();
    if (method == ISSI_SIP_ACK || method == ISSI_SIP_CANCEL)
        return true;

    // a request out of order is rejected with 500 and changes nothing (RFC 3261 12.2.2)
    if (m_remoteCSeq != 0U && cseq.getNumber() < m_remoteCSeq)
        return false;

    m_remoteCSeq = cseq.getNumber();
    if (method == ISSI_SIP_INVITE) {
        m_inviteCSeq = cseq.getNumber();
        m_invited = true;

        std::string contact = firstContact(request);
        if (!contact.empty())
            m_remoteTarget = contact;
    }

    return true;
}

/* Tests whether a received ACK acknowledges the INVITE received last. */

bool SIPDialog::acknowledges(const SIPMessage& ack) const
{
    if (!m_invited || !ack.isRequest() || ack.getMethod() != ISSI_SIP_ACK)
        return false;

    SIPCSeq cseq;
    return readCSeq(ack, cseq) && cseq.getMethod() == ISSI_SIP_ACK && cseq.getNumber() == m_inviteCSeq;
}

/* Builds a request within the dialog. */

bool SIPDialog::makeRequest(const std::string& method, const std::string& requestUri, const std::string& via,
    SIPMessage& request)
{
    if (!m_created || method == ISSI_SIP_ACK || method == ISSI_SIP_CANCEL)
        return false;

    // an empty local sequence number starts at 1, as the TIA-102.CACC examples do (RFC 3261 8.1.1.5)
    if (m_localCSeq >= CSEQ_MAX)
        return false;
    uint32_t next = m_localCSeq + 1U;

    std::string cseq;
    if (!SIPCSeq::make(next, method).encode(cseq))
        return false;

    SIPMessage made = SIPMessage::request(method, requestUri);
    made.addHeader("Via", via);
    made.addHeader("Max-Forwards", std::to_string(ISSI_SIP_MAX_FORWARDS));
    addDialogHeaders(made, cseq);

    request = made;
    m_localCSeq = next;
    return true;
}

/* Builds the ACK for a 2xx to an INVITE. */

bool SIPDialog::makeAck(const std::string& requestUri, const std::string& via, uint32_t inviteCSeq,
    SIPMessage& ack) const
{
    if (!m_created)
        return false;

    std::string cseq;
    if (!SIPCSeq::make(inviteCSeq, ISSI_SIP_ACK).encode(cseq))
        return false;

    SIPMessage made = SIPMessage::request(ISSI_SIP_ACK, requestUri);
    made.addHeader("Via", via);
    made.addHeader("Max-Forwards", std::to_string(ISSI_SIP_MAX_FORWARDS));
    addDialogHeaders(made, cseq);

    ack = made;
    return true;
}

/* Builds the CANCEL for a request sent. */

bool SIPDialog::makeCancel(const SIPMessage& request, SIPMessage& cancel)
{
    if (!request.isRequest() || request.getMethod() == ISSI_SIP_ACK || request.getMethod() == ISSI_SIP_CANCEL)
        return false;

    const std::string* via = request.getHeader("Via");
    const std::string* from = request.getHeader("From");
    const std::string* to = request.getHeader("To");
    const std::string* callId = request.getHeader("Call-ID");
    SIPCSeq cseq;
    if (via == nullptr || from == nullptr || to == nullptr || callId == nullptr || !readCSeq(request, cseq))
        return false;

    std::string cancelCSeq;
    if (!SIPCSeq::make(cseq.getNumber(), ISSI_SIP_CANCEL).encode(cancelCSeq))
        return false;

    // RFC 3261 9.1: the top Via alone, so the CANCEL shares the request's branch
    SIPMessage made = SIPMessage::request(ISSI_SIP_CANCEL, request.getRequestUri());
    made.addHeader("Via", *via);

    const std::string* maxForwards = request.getHeader("Max-Forwards");
    made.addHeader("Max-Forwards", (maxForwards != nullptr) ? *maxForwards :
        std::to_string(ISSI_SIP_MAX_FORWARDS));

    for (const std::string& route : request.getHeaders("Route"))
        made.addHeader("Route", route);

    made.addHeader("From", *from);
    made.addHeader("To", *to);
    made.addHeader("Call-ID", *callId);
    made.addHeader("CSeq", cancelCSeq);

    cancel = made;
    return true;
}

/* Splits a From or To value into the value without its tag parameter and the tag. */

bool SIPDialog::splitTag(const std::string& value, std::string& untagged, std::string& tag)
{
    // parameters inside the brackets belong to the URI, not to the header
    size_t start = value.find('>');
    start = (start == std::string::npos) ? 0U : start + 1U;

    size_t semicolon = value.find(';', start);
    while (semicolon != std::string::npos) {
        size_t end = value.find(';', semicolon + 1U);
        std::string param = value.substr(semicolon + 1U, (end == std::string::npos) ? std::string::npos :
            end - semicolon - 1U);

        size_t equals = param.find('=');
        if (equals != std::string::npos && strtolower(trim(param.substr(0U, equals))) == "tag") {
            tag = trim(param.substr(equals + 1U));
            untagged = trim(value.substr(0U, semicolon) + ((end == std::string::npos) ? std::string() :
                value.substr(end)));
            return true;
        }

        semicolon = end;
    }

    untagged = trim(value);
    tag.clear();
    return false;
}

// ---------------------------------------------------------------------------
//  SIPDialog Private Class Members
// ---------------------------------------------------------------------------

/* Adds the headers every request within the dialog carries. */

void SIPDialog::addDialogHeaders(SIPMessage& request, const std::string& cseq) const
{
    for (const std::string& route : m_routeSet)
        request.addHeader("Route", route);

    // a null tag is left out (RFC 3261 12.2.1.1)
    request.addHeader("From", m_localTag.empty() ? m_localUri : (m_localUri + ";tag=" + m_localTag));
    request.addHeader("To", m_remoteTag.empty() ? m_remoteUri : (m_remoteUri + ";tag=" + m_remoteTag));
    request.addHeader("Call-ID", m_callId);
    request.addHeader("CSeq", cseq);
}
