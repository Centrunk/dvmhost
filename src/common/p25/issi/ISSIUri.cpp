// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/ISSIUri.h"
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
    // fixed radical names, in RadicalType order from GROUP_CALL (TIA-102.BACA-B 3.4.1.2, TIA-102.BACD-B 3.4)
    const RadicalType::E FIXED_RADICALS[] = {
        RadicalType::GROUP_CALL, RadicalType::U2U_ORIG, RadicalType::U2U_DEST, RadicalType::SDM_SAP,
        RadicalType::RFSS_CAPABILITY
    };
    const char* const FIXED_RADICAL_NAMES[] = {
        "TIA-P25-Groupcall", "TIA-P25-U2Uorig", "TIA-P25-U2Udest", "TIA-P25-SDMsap", "TIA-P25-RFSSCapability"
    };
    const uint32_t FIXED_RADICAL_COUNT = sizeof(FIXED_RADICALS) / sizeof(FIXED_RADICALS[0]);

    // "user" parameter values, in UserType order from SU (TIA-102.BACA-B 3.4.1.3, TIA-102.BACD-B 3.4)
    const UserType::E USER_TYPES[] = {
        UserType::SU, UserType::SG, UserType::SD_SU, UserType::SD_SG, UserType::SD_SGFNE, UserType::SDMON_SU,
        UserType::SDMON_SG, UserType::SDMON_SGFNE, UserType::RFSS
    };
    const char* const USER_TYPE_NAMES[] = {
        "TIA-P25-SU", "TIA-P25-SG", "TIA-P25-SD-SU", "TIA-P25-SD-SG", "TIA-P25-SD-SGFNE", "TIA-P25-SDMON-SU",
        "TIA-P25-SDMON-SG", "TIA-P25-SDMON-SGFNE", "TIA-P25-RFSS"
    };
    const uint32_t USER_TYPE_COUNT = sizeof(USER_TYPES) / sizeof(USER_TYPES[0]);

    // hexadecimal digits of an su-id radical (WACN ID, System ID and Unit ID)
    const uint32_t SUID_DIGITS = ISSI_WACN_ID_DIGITS + ISSI_SYS_ID_DIGITS + ISSI_UNIT_ID_DIGITS;
    // hexadecimal digits of an sg-id radical (WACN ID, System ID and Group ID)
    const uint32_t SGID_DIGITS = ISSI_WACN_ID_DIGITS + ISSI_SYS_ID_DIGITS + ISSI_GROUP_ID_DIGITS;

    /* Returns the radical a user type can name, or NONE when the user type names no radical. */
    RadicalType::E radicalOfUser(UserType::E user)
    {
        switch (user) {
        case UserType::SU:
        case UserType::SD_SU:
        case UserType::SDMON_SU:
            return RadicalType::SUID;
        case UserType::SG:
        case UserType::SD_SG:
        case UserType::SD_SGFNE:
        case UserType::SDMON_SG:
        case UserType::SDMON_SGFNE:
            return RadicalType::SGID;
        case UserType::RFSS:
            return RadicalType::RFSS_CAPABILITY;
        default:
            return RadicalType::NONE;
        }
    }

    /* Checks that a user type can name a radical; no user type is consistent with every radical. */
    bool userMatchesRadical(UserType::E user, RadicalType::E radical)
    {
        if (user == UserType::NONE)
            return true;

        return radicalOfUser(user) == radical;
    }
} // namespace

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the ISSIUri class, naming "sip:p25dr" with no radical. */

ISSIUri::ISSIUri() :
    m_radical(RadicalType::NONE),
    m_wacnId(0U),
    m_sysId(0U),
    m_id(0U),
    m_domain(),
    m_user(UserType::NONE),
    m_looseRoute(false)
{
    /* stub */
}

/* Creates a URI with no radical, the form of a REGISTER Request-URI. */

ISSIUri ISSIUri::domainOnly(const ISSIDomain& domain)
{
    ISSIUri uri;
    uri.m_domain = domain;
    return uri;
}

/* Creates a URI naming an SU by its su-id. */

ISSIUri ISSIUri::su(uint32_t wacnId, uint32_t sysId, uint32_t unitId, const ISSIDomain& domain, UserType::E user)
{
    ISSIUri uri;
    uri.m_radical = RadicalType::SUID;
    uri.m_wacnId = wacnId;
    uri.m_sysId = sysId;
    uri.m_id = unitId;
    uri.m_domain = domain;
    uri.m_user = user;
    return uri;
}

/* Creates a URI naming an SG by its sg-id. */

ISSIUri ISSIUri::sg(uint32_t wacnId, uint32_t sysId, uint32_t groupId, const ISSIDomain& domain, UserType::E user)
{
    ISSIUri uri;
    uri.m_radical = RadicalType::SGID;
    uri.m_wacnId = wacnId;
    uri.m_sysId = sysId;
    uri.m_id = groupId;
    uri.m_domain = domain;
    uri.m_user = user;
    return uri;
}

/* Creates a URI naming one of the fixed radicals (TIA-P25-Groupcall and the like). */

ISSIUri ISSIUri::named(RadicalType::E radical, const ISSIDomain& domain, UserType::E user, bool looseRoute)
{
    ISSIUri uri;
    uri.m_radical = radical;
    uri.m_domain = domain;
    uri.m_user = user;
    uri.m_looseRoute = looseRoute;
    return uri;
}

/* Decodes an ISSI SIP URI. */

bool ISSIUri::decode(const std::string& text)
{
    const size_t schemeLength = ::strlen(ISSI_URI_SCHEME);
    if (text.length() <= schemeLength || text.length() > ISSI_URI_MAX_LENGTH)
        return false;

    // the scheme is compared without regard to case; "sips" and every other scheme are refused
    if (strtolower(text.substr(0U, schemeLength)) != ISSI_URI_SCHEME)
        return false;

    std::string rest = text.substr(schemeLength);
    size_t semicolon = rest.find(';');
    std::string address = rest.substr(0U, semicolon);
    std::string params = (semicolon == std::string::npos) ? std::string() : rest.substr(semicolon + 1U);

    ISSIUri decoded;

    // radical "@" domain, or the domain alone
    std::string domainText = address;
    size_t at = address.find('@');
    if (at != std::string::npos) {
        std::string radical = address.substr(0U, at);
        domainText = address.substr(at + 1U);
        if (radical.empty() || domainText.find('@') != std::string::npos)
            return false;

        std::string lower = strtolower(radical);
        for (uint32_t i = 0U; i < FIXED_RADICAL_COUNT; i++) {
            if (lower == strtolower(FIXED_RADICAL_NAMES[i])) {
                decoded.m_radical = FIXED_RADICALS[i];
                break;
            }
        }

        // su-id and sg-id are fixed-length hexadecimal; any other length (an snc-id included) is refused
        if (decoded.m_radical == RadicalType::NONE) {
            uint32_t idDigits = 0U;
            if (radical.length() == SUID_DIGITS) {
                decoded.m_radical = RadicalType::SUID;
                idDigits = ISSI_UNIT_ID_DIGITS;
            }
            else if (radical.length() == SGID_DIGITS) {
                decoded.m_radical = RadicalType::SGID;
                idDigits = ISSI_GROUP_ID_DIGITS;
            }
            else {
                return false;
            }

            if (!ISSIDomain::readHex(radical, 0U, ISSI_WACN_ID_DIGITS, decoded.m_wacnId) ||
                !ISSIDomain::readHex(radical, ISSI_WACN_ID_DIGITS, ISSI_SYS_ID_DIGITS, decoded.m_sysId) ||
                !ISSIDomain::readHex(radical, ISSI_WACN_ID_DIGITS + ISSI_SYS_ID_DIGITS, idDigits, decoded.m_id))
                return false;
        }
    }

    if (!decoded.m_domain.decode(domainText))
        return false;

    // parameters: "user" at most once, "lr" with or without a value, any other parameter skipped
    bool hasUser = false;
    size_t start = 0U;
    while (semicolon != std::string::npos && start <= params.length()) {
        size_t next = params.find(';', start);
        std::string param = params.substr(start, (next == std::string::npos) ? std::string::npos : next - start);
        if (param.empty())
            return false;

        size_t equals = param.find('=');
        std::string name = strtolower(param.substr(0U, equals));
        if (name.empty())
            return false;

        if (name == "user") {
            if (hasUser || equals == std::string::npos)
                return false;

            std::string value = strtolower(param.substr(equals + 1U));
            for (uint32_t i = 0U; i < USER_TYPE_COUNT; i++) {
                if (value == strtolower(USER_TYPE_NAMES[i])) {
                    decoded.m_user = USER_TYPES[i];
                    break;
                }
            }

            // an unknown user type (TIA-P25-PD-SNC included) is refused rather than read as none
            if (decoded.m_user == UserType::NONE)
                return false;

            hasUser = true;
        }
        else if (name == "lr") {
            decoded.m_looseRoute = true;
        }

        if (next == std::string::npos)
            break;

        start = next + 1U;
    }

    if (!userMatchesRadical(decoded.m_user, decoded.m_radical))
        return false;

    *this = decoded;
    return true;
}

/* Encodes this ISSI SIP URI. */

bool ISSIUri::encode(std::string& text) const
{
    if (!userMatchesRadical(m_user, m_radical))
        return false;

    std::string encoded = ISSI_URI_SCHEME;
    switch (m_radical) {
    case RadicalType::NONE:
        break;

    case RadicalType::SUID:
    case RadicalType::SGID:
        {
            uint32_t idMax = (m_radical == RadicalType::SUID) ? ISSI_UNIT_ID_MAX : ISSI_GROUP_ID_MAX;
            uint32_t idDigits = (m_radical == RadicalType::SUID) ? ISSI_UNIT_ID_DIGITS : ISSI_GROUP_ID_DIGITS;
            if (m_wacnId > ISSI_WACN_ID_MAX || m_sysId > ISSI_SYS_ID_MAX || m_id > idMax)
                return false;

            ISSIDomain::appendHex(encoded, m_wacnId, ISSI_WACN_ID_DIGITS);
            ISSIDomain::appendHex(encoded, m_sysId, ISSI_SYS_ID_DIGITS);
            ISSIDomain::appendHex(encoded, m_id, idDigits);
            encoded += '@';
        }
        break;

    default:
        {
            bool found = false;
            for (uint32_t i = 0U; i < FIXED_RADICAL_COUNT; i++) {
                if (FIXED_RADICALS[i] == m_radical) {
                    encoded += FIXED_RADICAL_NAMES[i];
                    found = true;
                    break;
                }
            }

            if (!found)
                return false;

            encoded += '@';
        }
        break;
    }

    std::string domain;
    if (!m_domain.encode(domain))
        return false;

    encoded += domain;

    if (m_user != UserType::NONE) {
        bool found = false;
        for (uint32_t i = 0U; i < USER_TYPE_COUNT; i++) {
            if (USER_TYPES[i] == m_user) {
                encoded += ";user=";
                encoded += USER_TYPE_NAMES[i];
                found = true;
                break;
            }
        }

        if (!found)
            return false;
    }

    if (m_looseRoute)
        encoded += ";lr";

    text = encoded;
    return true;
}

/* Compares two ISSI SIP URIs by radical, identifiers, domain, user type and "lr". */

bool ISSIUri::operator==(const ISSIUri& other) const
{
    return m_radical == other.m_radical && m_wacnId == other.m_wacnId && m_sysId == other.m_sysId &&
        m_id == other.m_id && m_domain == other.m_domain && m_user == other.m_user &&
        m_looseRoute == other.m_looseRoute;
}
