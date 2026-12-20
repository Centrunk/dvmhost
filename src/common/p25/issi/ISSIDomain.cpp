// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/ISSIDomain.h"
#include "common/Utils.h"

#include <cassert>
#include <vector>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the ISSIDomain class, naming "p25dr" alone. */

ISSIDomain::ISSIDomain() :
    m_type(DomainType::BARE),
    m_wacnId(0U),
    m_sysId(0U),
    m_rfssId(0U)
{
    /* stub */
}

/* Creates a system-name. */

ISSIDomain ISSIDomain::system(uint32_t wacnId, uint32_t sysId)
{
    ISSIDomain domain;
    domain.m_type = DomainType::SYSTEM;
    domain.m_wacnId = wacnId;
    domain.m_sysId = sysId;
    return domain;
}

/* Creates an rfss-name. */

ISSIDomain ISSIDomain::rfss(uint32_t wacnId, uint32_t sysId, uint32_t rfssId)
{
    ISSIDomain domain;
    domain.m_type = DomainType::RFSS;
    domain.m_wacnId = wacnId;
    domain.m_sysId = sysId;
    domain.m_rfssId = rfssId;
    return domain;
}

/* Decodes an ISSI domain name. */

bool ISSIDomain::decode(const std::string& text)
{
    if (text.empty() || text.length() > ISSI_URI_MAX_LENGTH)
        return false;

    // split on the dots; an empty label (leading, trailing or doubled dot) is malformed
    std::vector<std::string> labels;
    size_t start = 0U;
    while (true) {
        size_t dot = text.find('.', start);
        std::string label = text.substr(start, (dot == std::string::npos) ? std::string::npos : dot - start);
        if (label.empty())
            return false;

        labels.push_back(label);
        if (dot == std::string::npos)
            break;

        start = dot + 1U;
    }

    if (labels.size() != 1U && labels.size() != 3U && labels.size() != 4U)
        return false;

    // the literal is compared without regard to case (TIA-102.BACA-B-2 3.5)
    if (strtolower(labels.back()) != ISSI_DOMAIN_SUFFIX)
        return false;

    ISSIDomain decoded;
    if (labels.size() == 1U) {
        *this = decoded;
        return true;
    }

    // system-name and rfss-name end in "sss.wwwww."
    const std::string& sysLabel = labels[labels.size() - 3U];
    const std::string& wacnLabel = labels[labels.size() - 2U];
    if (sysLabel.length() != ISSI_SYS_ID_DIGITS || wacnLabel.length() != ISSI_WACN_ID_DIGITS)
        return false;
    if (!readHex(sysLabel, 0U, ISSI_SYS_ID_DIGITS, decoded.m_sysId) || !readHex(wacnLabel, 0U, ISSI_WACN_ID_DIGITS, decoded.m_wacnId))
        return false;

    if (labels.size() == 3U) {
        decoded.m_type = DomainType::SYSTEM;
        *this = decoded;
        return true;
    }

    // An RFSS ID of 255 or less is always two digits and only a larger one is four, so each ID has exactly
    // one spelling; $00 and $FF are reserved (TIA-102.BACA-B 3.4.1.1).
    const std::string& rfssLabel = labels[0U];
    uint32_t rfssId = 0U;
    if (rfssLabel.length() == ISSI_RFSS_ID_SHORT_DIGITS) {
        if (!readHex(rfssLabel, 0U, ISSI_RFSS_ID_SHORT_DIGITS, rfssId))
            return false;
    }
    else if (rfssLabel.length() == ISSI_RFSS_ID_LONG_DIGITS) {
        if (!readHex(rfssLabel, 0U, ISSI_RFSS_ID_LONG_DIGITS, rfssId) || rfssId <= ISSI_RFSS_ID_SHORT_MAX)
            return false;
    }
    else {
        return false;
    }

    if (rfssId == ISSI_RFSS_ID_RESERVED_LOW || rfssId == ISSI_RFSS_ID_RESERVED_HIGH)
        return false;

    decoded.m_type = DomainType::RFSS;
    decoded.m_rfssId = rfssId;
    *this = decoded;
    return true;
}

/* Encodes this ISSI domain name. */

bool ISSIDomain::encode(std::string& text) const
{
    if (m_type != DomainType::BARE && m_type != DomainType::SYSTEM && m_type != DomainType::RFSS)
        return false;

    std::string encoded;
    if (m_type == DomainType::RFSS) {
        if (m_rfssId == ISSI_RFSS_ID_RESERVED_LOW || m_rfssId == ISSI_RFSS_ID_RESERVED_HIGH || m_rfssId > ISSI_RFSS_ID_MAX)
            return false;

        appendHex(encoded, m_rfssId, (m_rfssId > ISSI_RFSS_ID_SHORT_MAX) ? ISSI_RFSS_ID_LONG_DIGITS : ISSI_RFSS_ID_SHORT_DIGITS);
        encoded += '.';
    }

    // a system-name and an rfss-name both end in "sss.wwwww."
    if (m_type != DomainType::BARE) {
        if (m_sysId > ISSI_SYS_ID_MAX || m_wacnId > ISSI_WACN_ID_MAX)
            return false;

        appendHex(encoded, m_sysId, ISSI_SYS_ID_DIGITS);
        encoded += '.';
        appendHex(encoded, m_wacnId, ISSI_WACN_ID_DIGITS);
        encoded += '.';
    }

    encoded += ISSI_DOMAIN_SUFFIX;
    text = encoded;
    return true;
}

/* Compares two ISSI domain names by form and field values. */

bool ISSIDomain::operator==(const ISSIDomain& other) const
{
    return m_type == other.m_type && m_wacnId == other.m_wacnId && m_sysId == other.m_sysId &&
        m_rfssId == other.m_rfssId;
}

/* Writes a value as a fixed number of upper case hexadecimal digits. */

void ISSIDomain::appendHex(std::string& text, uint32_t value, uint32_t digits)
{
    assert(digits >= 1U && digits <= 8U);

    static const char HEX_DIGITS[] = "0123456789ABCDEF";
    for (uint32_t i = digits; i > 0U; i--) {
        text += HEX_DIGITS[(value >> ((i - 1U) * 4U)) & 0x0FU];
    }
}

/* Reads exactly the given number of hexadecimal digits, in either case. */

bool ISSIDomain::readHex(const std::string& text, size_t offset, uint32_t digits, uint32_t& value)
{
    assert(digits >= 1U && digits <= 8U);

    if (offset > text.length() || text.length() - offset < digits)
        return false;

    uint32_t result = 0U;
    for (uint32_t i = 0U; i < digits; i++) {
        char c = text[offset + i];
        uint32_t nibble = 0U;
        if (c >= '0' && c <= '9')
            nibble = (uint32_t)(c - '0');
        else if (c >= 'A' && c <= 'F')
            nibble = (uint32_t)(c - 'A') + 10U;
        else if (c >= 'a' && c <= 'f')
            nibble = (uint32_t)(c - 'a') + 10U;
        else
            return false;

        result = (result << 4) | nibble;
    }

    value = result;
    return true;
}
