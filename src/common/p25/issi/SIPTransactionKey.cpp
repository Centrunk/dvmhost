// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/SIPTransactionKey.h"
#include "common/p25/issi/ISSIDefines.h"
#include "common/p25/issi/SIPHeaderFields.h"
#include "common/Utils.h"

#include <cstring>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

namespace
{
    // the Via header name, which getHeader() also finds under its compact form "v"
    const char VIA_HEADER[] = "Via";
    // the CSeq header name
    const char CSEQ_HEADER[] = "CSeq";

    /* Decodes the top Via of a message and checks that its branch identifies a transaction. */
    bool topVia(const SIPMessage& message, SIPVia& via)
    {
        // every value of one Via line, or several lines, is a separate element; the ISSI has no proxies, so
        // a message holds one, and a line listing several fails to decode and makes no key
        const std::string* value = message.getHeader(VIA_HEADER);
        if (value == nullptr)
            return false;

        SIPVia decoded;
        if (!decoded.decode(*value))
            return false;

        // Via decoding already requires the magic cookie; RFC 3261 17.2.3 relies on the branch being unique,
        // which a bare cookie is not (some peers send one on the ACK for a 2xx).
        if (decoded.getBranch().length() <= ::strlen(ISSI_SIP_BRANCH_COOKIE))
            return false;

        via = decoded;
        return true;
    }
} // namespace

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPTransactionKey class, an empty key. */

SIPTransactionKey::SIPTransactionKey() :
    m_branch(),
    m_sentBy(),
    m_method()
{
    /* stub */
}

/* Makes the client transaction key of a request being sent, or of a response received for it. */

bool SIPTransactionKey::forClient(const SIPMessage& message, SIPTransactionKey& key)
{
    SIPVia via;
    if (!topVia(message, via))
        return false;

    // RFC 3261 17.1.3 matches on the CSeq method, since a CANCEL shares its INVITE's branch
    const std::string* value = message.getHeader(CSEQ_HEADER);
    SIPCSeq cseq;
    if (value == nullptr || !cseq.decode(*value))
        return false;

    key.m_branch = strtolower(via.getBranch());
    key.m_sentBy.clear();
    key.m_method = cseq.getMethod();
    return true;
}

/* Makes the server transaction key of a received request. */

bool SIPTransactionKey::forServer(const SIPMessage& request, SIPTransactionKey& key)
{
    if (!request.isRequest())
        return false;

    // an ACK to a non-2xx final response belongs to the INVITE transaction (RFC 3261 17.2.3 item 3)
    std::string method = request.getMethod();
    if (method == ISSI_SIP_ACK)
        method = ISSI_SIP_INVITE;

    return makeServer(request, method, key);
}

/* Makes the server transaction key of the INVITE a received CANCEL targets. */

bool SIPTransactionKey::forCancelTarget(const SIPMessage& cancel, SIPTransactionKey& key)
{
    if (!cancel.isRequest() || cancel.getMethod() != ISSI_SIP_CANCEL)
        return false;

    return makeServer(cancel, ISSI_SIP_INVITE, key);
}

/* Tests whether two keys identify the same transaction. */

bool SIPTransactionKey::operator==(const SIPTransactionKey& key) const
{
    return m_branch == key.m_branch && m_sentBy == key.m_sentBy && m_method == key.m_method;
}

/* Tests whether two keys identify different transactions. */

bool SIPTransactionKey::operator!=(const SIPTransactionKey& key) const
{
    return !(*this == key);
}

/* Orders keys, by branch, then sent-by, then method. */

bool SIPTransactionKey::operator<(const SIPTransactionKey& key) const
{
    if (m_branch != key.m_branch)
        return m_branch < key.m_branch;
    if (m_sentBy != key.m_sentBy)
        return m_sentBy < key.m_sentBy;

    return m_method < key.m_method;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Makes a server transaction key with a given method. */

bool SIPTransactionKey::makeServer(const SIPMessage& request, const std::string& method, SIPTransactionKey& key)
{
    SIPVia via;
    if (!topVia(request, via))
        return false;

    // RFC 3261 17.2.3 item 2 guards against a branch duplicated by another client; in the ISSI the sent-by is
    // the sending RFSS's name (TIA-102.BACA-B 3.5.17), compared in its encoded form so case does not matter
    std::string sentBy;
    if (!via.getDomain().encode(sentBy))
        return false;

    key.m_branch = strtolower(via.getBranch());
    key.m_sentBy = sentBy;
    key.m_method = method;
    return true;
}
