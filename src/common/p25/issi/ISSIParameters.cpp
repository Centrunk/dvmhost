// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/ISSIParameters.h"
#include "common/p25/issi/SIPMessage.h"
#include "common/Utils.h"

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

namespace
{
    // long and compact names of the X-TIA-P25-ISSI parameters (TIA-102.BACA-B-2 3.8.1 - 3.8.5)
    const char* const NAMES[][2] = {
        // group service profile (3.8.1)
        { "g-access", "g-as" }, { "g-agroup", "g-ag" }, { "g-pri", "g-p" }, { "g-ecap", "g-ec" },
        { "g-eprempt", "g-ep" }, { "g-rfhangt", "g-h" }, { "g-ccsetupT", "g-c" }, { "g-intmode", "g-in" },
        { "g-sec", "g-s" }, { "g-ic", "g-ic" }, { "g-icsecstart", "g-ics" }, { "g-alias", "g-als" },

        // user service profile (3.8.2)
        { "u-access", "u-as" }, { "u-dup", "u-d" }, { "u-sec", "u-s" }, { "u-gcall", "u-g" },
        { "u-ucall", "u-uc" }, { "u-upri", "u-p" }, { "u-iccall", "u-icc" }, { "u-icsec", "u-ics" },
        { "u-icpri", "u-icp" }, { "u-authtype", "u-at" }, { "u-authpol", "u-apo" }, { "u-authparm", "u-apa" },
        { "u-availcheck", "u-ac" }, { "u-prefsetup", "u-prf" }, { "u-radioinhib", "u-rdinh" },
        { "u-packetdata", "u-pd" }, { "u-alias", "u-als" },

        // RFSS capability (3.8.3); B-2 writes the long vocoder mode name with a stray space, "r- vmodecap"
        { "r-ucall-sec", "r-us" }, { "r-ucall-clear", "r-uc" }, { "r-gcall-sec", "r-gs" },
        { "r-gcall-clear", "r-gc" }, { "r-gcall-econf", "r-ecg" }, { "r-gcall-cconf", "r-ccg" },
        { "r-sd-ealarm", "r-sd-ea" }, { "r-sd-ealarmc", "r-sd-ec" }, { "r-sd-egroupc", "r-sd-gc" },
        { "r-sd-calert", "r-sd-ca" }, { "r-sd-smsg", "r-sd-sm" }, { "r-sd-squery", "r-sd-sq" },
        { "r-sd-supdate", "r-sd-su" }, { "r-sd-rum", "r-sd-rm" }, { "r-sd-rume", "r-sd-re" },
        { "r-sd-rcheck", "r-sd-rc" }, { "r-sd-rdetach", "r-sd-rd" }, { "r-sd-rinhibit", "r-sd-ri" },
        { "r-sd-runinhibit", "r-sd-ru" }, { "r-pdata", "r-pd" }, { "r-adjsite", "r-as" },
        { "r-roam-unit", "r-ru" }, { "r-roam-grp", "r-rg" }, { "r-rfss-known", "r-rk" },
        { "r-vmodecap", "r-vmc" },

        // register parameters (3.8.4)
        { "r-force", "r-f" }, { "r-confirm", "r-c" }, { "r-presence", "r-p" }, { "r-roaming", "r-r" },
        { "r-authentication", "r-a" }, { "r-emergency", "r-e" }, { "snc-change", "snc-c" },
        { "r-vocodermode", "r-vm" },

        // call parameters (3.8.5)
        { "c-initrans", "c-i" }, { "c-resavail", "c-r" }, { "c-pref", "c-prf" }, { "c-duplex", "c-d" },
        { "c-incallroaming", "c-icr" }, { "c-groupcalltype", "c-gct" }, { "c-protected", "c-prot" },
        { "c-consoletransmitrequestpriority", "c-ctxrp" }
    };
    const uint32_t NAME_COUNT = sizeof(NAMES) / sizeof(NAMES[0]);

    /* Removes leading and trailing spaces and horizontal tabs. */
    std::string trim(const std::string& text)
    {
        size_t start = text.find_first_not_of(" \t");
        if (start == std::string::npos)
            return std::string();

        size_t end = text.find_last_not_of(" \t");
        return text.substr(start, end - start + 1U);
    }

    /* Sets the failure reason when the caller asked for one. */
    bool fail(const char** reason, const char* text)
    {
        if (reason != nullptr)
            *reason = text;

        return false;
    }
} // namespace

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the ISSIParameters class. */

ISSIParameters::ISSIParameters() :
    m_parameters()
{
    /* stub */
}

/* Decodes the parameters of an X-TIA-P25-ISSI body. */

bool ISSIParameters::decode(const std::string& content, const char** reason)
{
    std::vector<Parameter> parameters;

    size_t start = 0U;
    while (start < content.length()) {
        size_t end = content.find('\n', start);
        if (end == std::string::npos)
            end = content.length();

        std::string line = content.substr(start, end - start);
        start = end + 1U;

        if (!line.empty() && line[line.length() - 1U] == '\r')
            line.erase(line.length() - 1U);

        // a bare CR or any other control character is not part of a parameter line
        if (!SIPMessage::isLineText(line))
            return fail(reason, "control character in parameter line");

        line = trim(line);
        if (line.empty())
            continue;

        size_t colon = line.find(':');
        if (colon == std::string::npos)
            return fail(reason, "parameter line has no colon");

        std::string name = trim(line.substr(0U, colon));
        if (!SIPMessage::isToken(name))
            return fail(reason, "parameter name is not a token");

        if (parameters.size() >= ISSI_BODY_MAX_PARAMETERS)
            return fail(reason, "too many parameters");

        parameters.push_back(Parameter { canonicalName(name), trim(line.substr(colon + 1U)) });
    }

    m_parameters = parameters;
    return true;
}

/* Encodes these parameters as an X-TIA-P25-ISSI body. */

bool ISSIParameters::encode(std::string& content) const
{
    std::string encoded;
    for (const Parameter& parameter : m_parameters) {
        if (!SIPMessage::isToken(parameter.name) || !SIPMessage::isLineText(parameter.value))
            return false;

        encoded += parameter.name;
        encoded += ':';
        encoded += parameter.value;
        encoded += "\r\n";
    }

    content = encoded;
    return true;
}

/* Appends a parameter. */

void ISSIParameters::add(const std::string& name, const std::string& value)
{
    m_parameters.push_back(Parameter { canonicalName(name), value });
}

/* Removes every instance of a parameter. */

void ISSIParameters::remove(const std::string& name)
{
    const std::string stored = canonicalName(name);

    std::vector<Parameter> kept;
    for (const Parameter& parameter : m_parameters) {
        if (parameter.name != stored)
            kept.push_back(parameter);
    }

    m_parameters = kept;
}

/* Gets the value of the first instance of a parameter. */

const std::string* ISSIParameters::get(const std::string& name) const
{
    const std::string stored = canonicalName(name);
    for (const Parameter& parameter : m_parameters) {
        if (parameter.name == stored)
            return &parameter.value;
    }

    return nullptr;
}

/* Gets the values of every instance of a parameter, in body order. */

std::vector<std::string> ISSIParameters::getAll(const std::string& name) const
{
    const std::string stored = canonicalName(name);

    std::vector<std::string> values;
    for (const Parameter& parameter : m_parameters) {
        if (parameter.name == stored)
            values.push_back(parameter.value);
    }

    return values;
}

/* Maps a parameter name to the form it is stored in. */

std::string ISSIParameters::canonicalName(const std::string& name)
{
    const std::string lower = strtolower(name);
    for (uint32_t i = 0U; i < NAME_COUNT; i++) {
        if (lower == strtolower(NAMES[i][0U]) || lower == strtolower(NAMES[i][1U]))
            return NAMES[i][0U];
    }

    return lower;
}
