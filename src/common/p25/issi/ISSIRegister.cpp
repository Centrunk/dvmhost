// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/ISSIRegister.h"
#include "common/p25/issi/SIPTransactionLayer.h"
#include "common/Utils.h"

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

namespace
{
    // register parameter names, in long form (TIA-102.BACA-B 3.8.4)
    const char R_FORCE[] = "r-force";
    const char R_CONFIRM[] = "r-confirm";
    const char R_PRESENCE[] = "r-presence";
    const char R_ROAMING[] = "r-roaming";
    const char R_AUTHENTICATION[] = "r-authentication";
    const char R_EMERGENCY[] = "r-emergency";
    const char R_VOCODER_MODE[] = "r-vocodermode";

    // Content-Disposition of every X-TIA-P25-ISSI body (TIA-102.BACA-B 3.5.5)
    const char HANDLING_REQUIRED[] = "session; handling=required";

    /* Removes leading and trailing spaces and horizontal tabs. */
    std::string trim(const std::string& text)
    {
        size_t start = text.find_first_not_of(" \t");
        if (start == std::string::npos)
            return std::string();

        size_t end = text.find_last_not_of(" \t");
        return text.substr(start, end - start + 1U);
    }

    /* Sets the failure of a REGISTER that cannot be read. */
    bool refuse(uint16_t status, const char* fault, uint16_t& failureStatus, const char** reason)
    {
        failureStatus = status;
        if (reason != nullptr)
            *reason = fault;
        return false;
    }

    /* Reads a boolean register parameter, which is 0 or 1 when present. */
    bool readBoolean(const ISSIParameters& body, const char* name, bool& value)
    {
        const std::string* text = body.get(name);
        if (text == nullptr)
            return true;

        if (*text == "0") {
            value = false;
            return true;
        }

        if (*text == "1") {
            value = true;
            return true;
        }

        return false;
    }

    /* Splits a Warning header value into its elements, at commas outside quoted strings. */
    std::vector<std::string> splitWarnings(const std::string& value)
    {
        std::vector<std::string> elements;
        std::string element;
        bool quoted = false;
        bool escaped = false;
        for (char c : value) {
            if (quoted && escaped) {
                escaped = false;
            }
            else if (quoted && c == '\\') {
                escaped = true;
            }
            else if (c == '"') {
                quoted = !quoted;
            }
            else if (c == ',' && !quoted) {
                elements.push_back(element);
                element.clear();
                continue;
            }

            element += c;
        }

        elements.push_back(element);
        return elements;
    }

    /* Tests whether a URI names a mobility object at "p25dr": an su-id or sg-id radical at the bare domain. */
    bool isObject(const ISSIUri& uri)
    {
        return (uri.getRadical() == RadicalType::SUID || uri.getRadical() == RadicalType::SGID) &&
            uri.getDomain().getType() == DomainType::BARE;
    }
} // namespace

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the RegisterParameters structure, every parameter at its default. */

ISSIRegister::RegisterParameters::RegisterParameters() :
    force(false),
    confirm(false),
    presence(false),
    roaming(true),
    authentication(false),
    emergency(false),
    vocoderModes()
{
    /* stub */
}

/* Initializes a new instance of the ISSIRegister class, an empty Register-Query. */

ISSIRegister::ISSIRegister() :
    m_type(RegisterType::QUERY),
    m_target(),
    m_object(),
    m_contact(),
    m_expires(0U),
    m_parameters()
{
    /* stub */
}

/* Reads a received REGISTER request. */

bool ISSIRegister::decode(const SIPMessage& request, uint16_t& failureStatus, const char** reason)
{
    if (!request.isRequest() || request.getMethod() != ISSI_SIP_REGISTER)
        return refuse(400U, "not a REGISTER request", failureStatus, reason);

    // the Request-URI names the RFSS the request is for, by its domain alone (TIA-102.BACA-B Tables 10 and 11)
    ISSIUri requestUri;
    if (!requestUri.decode(request.getRequestUri()) || requestUri.getRadical() != RadicalType::NONE ||
        requestUri.getDomain().getType() != DomainType::RFSS)
        return refuse(400U, "Request-URI does not name an RFSS domain", failureStatus, reason);

    // From and To both name the object (TIA-102.BACA-B Table 41)
    const std::string* toValue = request.getHeader("To");
    const std::string* fromValue = request.getHeader("From");
    SIPNameAddr to;
    SIPNameAddr from;
    if (toValue == nullptr || fromValue == nullptr || !to.decode(*toValue) || !from.decode(*fromValue))
        return refuse(400U, "From or To is missing or malformed", failureStatus, reason);
    if (!isObject(to.getUri()))
        return refuse(400U, "To does not name a mobility object", failureStatus, reason);
    if (from.getUri() != to.getUri())
        return refuse(400U, "From and To name different objects", failureStatus, reason);

    // a Contact names the same object at the serving RFSS's domain (TIA-102.BACA-B 5.2, Table 14)
    bool hasContact = false;
    ISSIUri contact;
    if (!readContact(request, hasContact, contact))
        return refuse(400U, "Contact is malformed or repeated", failureStatus, reason);
    if (hasContact && (contact.getRadical() != to.getUri().getRadical() ||
        contact.getWACNId() != to.getUri().getWACNId() || contact.getSysId() != to.getUri().getSysId() ||
        contact.getId() != to.getUri().getId() || contact.getUser() != to.getUri().getUser() ||
        contact.getDomain().getType() != DomainType::RFSS))
        return refuse(400U, "Contact does not name the object at an RFSS domain", failureStatus, reason);

    bool hasExpires = false;
    uint32_t expires = 0U;
    if (!readExpires(request, hasExpires, expires))
        return refuse(400U, "Expires is malformed or repeated", failureStatus, reason);

    // the Contact and Expires alone tell the variants apart (TIA-102.BACA-B 5.2)
    RegisterType::E type;
    if (hasContact && hasExpires && expires != 0U)
        type = RegisterType::REGISTER;
    else if (!hasContact && !hasExpires)
        type = RegisterType::QUERY;
    else if (hasContact && hasExpires && expires == 0U)
        type = RegisterType::DEREGISTER;
    else
        return refuse(400U, "Contact and Expires make no REGISTER variant", failureStatus, reason);

    // The TIA-102.CACC registrations carry their register parameters with no Content-Type, so a body without one
    // is read as X-TIA-P25-ISSI.
    RegisterParameters parameters;
    if (!request.getBody().empty()) {
        const std::string* contentType = request.getHeader("Content-Type");
        if (contentType != nullptr &&
            strtolower(trim(contentType->substr(0U, contentType->find(';')))) != ISSI_SIP_CONTENT_ISSI)
            return refuse(415U, "body is not X-TIA-P25-ISSI", failureStatus, reason);

        ISSIParameters body;
        const char* fault = nullptr;
        if (!body.decode(request.getBody(), &fault) || !decodeParameters(body, parameters, &fault))
            return refuse(488U, fault, failureStatus, reason);
    }

    m_type = type;
    m_target = requestUri.getDomain();
    m_object = to.getUri();
    m_contact = hasContact ? contact : ISSIUri();
    m_expires = expires;
    m_parameters = parameters;
    return true;
}

/* Tests whether the object is an SU or an SG. */

bool ISSIRegister::isSupportedObject() const
{
    // a URI with no user parameter is taken by its radical
    switch (m_object.getUser()) {
    case UserType::SU:
    case UserType::SG:
        return true;
    case UserType::NONE:
        return m_object.getRadical() == RadicalType::SUID || m_object.getRadical() == RadicalType::SGID;
    default:
        return false;
    }
}

/* Builds a REGISTER request. */

bool ISSIRegister::makeRequest(RegisterType::E type, const ISSIDomain& target, const ISSIUri& object,
    const ISSIDomain& serving, uint32_t expires, const std::string& via, const std::string& callId,
    const std::string& fromTag, uint32_t cseq, const RegisterParameters& parameters, SIPMessage& request)
{
    if (!isObject(object) || target.getType() != DomainType::RFSS || via.empty() || callId.empty() ||
        fromTag.empty())
        return false;
    if (type == RegisterType::REGISTER && expires == 0U)
        return false;

    bool hasContact = type != RegisterType::QUERY;
    if (hasContact && serving.getType() != DomainType::RFSS)
        return false;

    std::string requestUri;
    std::string fromText;
    std::string toText;
    std::string cseqText;
    std::string contactText;
    if (!ISSIUri::domainOnly(target).encode(requestUri) || !SIPNameAddr::make(object, fromTag).encode(fromText) ||
        !SIPNameAddr::make(object, "").encode(toText) || !SIPCSeq::make(cseq, ISSI_SIP_REGISTER).encode(cseqText))
        return false;
    if (hasContact && !SIPNameAddr::make(objectAt(object, serving), "").encode(contactText))
        return false;

    ISSIParameters body;
    std::string content;
    if (!encodeParameters(parameters, body) || !body.encode(content))
        return false;

    // header order follows the TIA-102.CACC registrations
    SIPMessage made = SIPMessage::request(ISSI_SIP_REGISTER, requestUri);
    made.addHeader("Via", via);
    made.addHeader("Max-Forwards", std::to_string(ISSI_SIP_MAX_FORWARDS));
    made.addHeader("From", fromText);
    made.addHeader("To", toText);
    made.addHeader("Call-ID", callId);
    made.addHeader("CSeq", cseqText);
    if (hasContact) {
        made.addHeader("Contact", contactText);
        made.addHeader("Expires", std::to_string((type == RegisterType::REGISTER) ? expires : 0U));
    }

    made.addHeader("Allow", ISSI_SIP_ALLOW);
    made.addHeader("Accept", ISSI_SIP_ACCEPT);

    // a body carries its type (RFC 3261 20.15), which the TIA-102.CACC registrations leave out
    if (!content.empty()) {
        made.addHeader("Content-Disposition", HANDLING_REQUIRED);
        made.addHeader("Content-Type", ISSI_SIP_CONTENT_ISSI);
        made.setBody(content);
    }

    request = made;
    return true;
}

/* Builds the 200 (OK) to this REGISTER. */

bool ISSIRegister::makeOk(const SIPMessage& request, const ISSIDomain& responder, bool withContact,
    uint32_t expires, const std::string& toTag, const ISSIParameters& body, SIPMessage& response) const
{
    if (!isObject(m_object) || responder.getType() != DomainType::RFSS)
        return false;

    // Table 42: a Contact answers a Register-Register, may answer a Register-Query, and never a Register-Deregister
    bool hasContact = (m_type == RegisterType::REGISTER) || (m_type == RegisterType::QUERY && withContact);
    uint32_t answered = (m_type == RegisterType::DEREGISTER) ? 0U : expires;
    if (m_type != RegisterType::DEREGISTER && expires == 0U)
        return false;

    // One binding, between the requester and the home, naming the responding RFSS (TIA-102.BACA-B-2 5.5 general
    // requirements 9 and 10); RFC 3261 10.3 would list every binding at the serving RFSS's domain instead.
    std::string contactText;
    if (hasContact && !SIPNameAddr::make(objectAt(m_object, responder), "").encode(contactText))
        return false;

    std::string content;
    if (!body.encode(content))
        return false;

    SIPMessage made = SIPTransactionLayer::makeResponse(request, 200U, "OK", toTag);
    if (hasContact)
        made.addHeader("Contact", contactText);
    made.addHeader("Expires", std::to_string(answered));
    made.addHeader("Allow", ISSI_SIP_ALLOW);

    if (!content.empty()) {
        made.addHeader("Content-Disposition", HANDLING_REQUIRED);
        made.addHeader("Content-Type", ISSI_SIP_CONTENT_ISSI);
        made.setBody(content);
    }

    response = made;
    return true;
}

/* Builds a response carrying a P25 condition code in a Warning. */

bool ISSIRegister::makeFailure(const SIPMessage& request, ConditionCode::E conditionCode,
    const ISSIDomain& responder, WarningRole::E role, const std::string& toTag, SIPMessage& response)
{
    uint16_t status = statusOf(conditionCode);
    const char* phrase = nullptr;
    switch (status) {
    case 183U:
        phrase = "Session Progress";
        break;
    case 403U:
        phrase = "Forbidden";
        break;
    case 404U:
        phrase = "Not Found";
        break;
    default:
        return false;
    }

    std::string warning;
    if (!SIPWarning::make(responder, (uint8_t)conditionCode, textOf(conditionCode), role).encode(warning))
        return false;

    SIPMessage made = SIPTransactionLayer::makeResponse(request, status, phrase, toTag);
    made.addHeader("Allow", ISSI_SIP_ALLOW);
    made.addHeader("Warning", warning);

    response = made;
    return true;
}

/* Gets the SIP status a condition code is answered with. */

uint16_t ISSIRegister::statusOf(ConditionCode::E conditionCode)
{
    switch (conditionCode) {
    case ConditionCode::MME_SU_REG_DISALLOWED:
    case ConditionCode::MME_SG_REG_DISALLOWED:
    case ConditionCode::MME_MUST_CONFIRM_SU_PRESENCE:
    case ConditionCode::GEN_PROC_UNSUPPORTED:
    case ConditionCode::MME_OBJECT_REG_DISALLOWED:
    case ConditionCode::MME_SU_AUTHEN_REQUIRED:
    case ConditionCode::MME_SU_INFO_NOT_AUTHOR:
    case ConditionCode::MME_OBJ_NOT_REG_AT_SERV:
        return 403U;
    case ConditionCode::MME_SG_UNKNOWN:
    case ConditionCode::MME_SU_UNKNOWN:
    case ConditionCode::MME_OBJECT_UNKNOWN:
        return 404U;
    case ConditionCode::MME_PROCESSING_HOME_QUERY:
        return 183U;
    default:
        return 0U;
    }
}

/* Gets the condition text of a condition code. */

const char* ISSIRegister::textOf(ConditionCode::E conditionCode)
{
    switch (conditionCode) {
    case ConditionCode::MME_SU_REG_DISALLOWED:
        return "SU not authorized";
    case ConditionCode::MME_SG_REG_DISALLOWED:
        return "SG not authorized";
    case ConditionCode::MME_MUST_CONFIRM_SU_PRESENCE:
        return "SU presence confirmation required";
    case ConditionCode::GEN_PROC_UNSUPPORTED:
        return "Requested procedure not supported";
    case ConditionCode::MME_SG_UNKNOWN:
        return "Unknown target group";
    case ConditionCode::MME_SU_UNKNOWN:
        return "Unknown SU";
    case ConditionCode::MME_OBJECT_UNKNOWN:
        return "Unknown Mobility Object";
    case ConditionCode::MME_OBJECT_REG_DISALLOWED:
        return "Registration of mobility object disallowed";
    case ConditionCode::MME_SU_AUTHEN_REQUIRED:
        return "SU Requires Authentication";
    case ConditionCode::MME_PROCESSING_HOME_QUERY:
        return "Query processing in progress";
    case ConditionCode::MME_SU_INFO_NOT_AUTHOR:
        return "SU info not authorized";
    case ConditionCode::MME_OBJ_NOT_REG_AT_SERV:
        return "Mobility object is not registered at this Serving RFSS";
    default:
        return "";
    }
}

/* Reads the first P25 condition carried by a response's Warning header fields. */

bool ISSIRegister::readCondition(const SIPMessage& response, SIPWarning& warning)
{
    for (const std::string& value : response.getHeaders("Warning")) {
        for (const std::string& element : splitWarnings(value)) {
            SIPWarning decoded;
            if (decoded.decode(element)) {
                warning = decoded;
                return true;
            }
        }
    }

    return false;
}

/* Reads the Expires header field of a message. */

bool ISSIRegister::readExpires(const SIPMessage& message, bool& present, uint32_t& expires)
{
    std::vector<std::string> values = message.getHeaders("Expires");
    if (values.empty()) {
        present = false;
        expires = 0U;
        return true;
    }

    if (values.size() > 1U)
        return false;

    // delta-seconds is 1*DIGIT; the TIA-102.BACA-B examples answer with 4294967295 (RFC 3261 20.19)
    std::string text = trim(values[0U]);
    if (text.empty() || text.length() > ISSI_SIP_EXPIRES_MAX_DIGITS ||
        text.find_first_not_of("0123456789") != std::string::npos)
        return false;

    uint64_t value = std::stoull(text);
    if (value > 0xFFFFFFFFULL)
        return false;

    present = true;
    expires = (uint32_t)value;
    return true;
}

/* Reads the Contact header field of a message as one ISSI name-addr. */

bool ISSIRegister::readContact(const SIPMessage& message, bool& present, ISSIUri& contact)
{
    std::vector<std::string> values = message.getHeaders("Contact");
    if (values.empty()) {
        present = false;
        return true;
    }

    // a wildcard or a list is not a name-addr, and is refused with it
    SIPNameAddr decoded;
    if (values.size() > 1U || !decoded.decode(values[0U]))
        return false;

    present = true;
    contact = decoded.getUri();
    return true;
}

/* Reads register parameters from an X-TIA-P25-ISSI body. */

bool ISSIRegister::decodeParameters(const ISSIParameters& body, RegisterParameters& parameters, const char** reason)
{
    RegisterParameters decoded;
    if (!readBoolean(body, R_FORCE, decoded.force) || !readBoolean(body, R_CONFIRM, decoded.confirm) ||
        !readBoolean(body, R_PRESENCE, decoded.presence) || !readBoolean(body, R_ROAMING, decoded.roaming) ||
        !readBoolean(body, R_AUTHENTICATION, decoded.authentication) ||
        !readBoolean(body, R_EMERGENCY, decoded.emergency)) {
        if (reason != nullptr)
            *reason = "register parameter is not 0 or 1";
        return false;
    }

    // a Home Query is Forced, Confirmed or Normal, never both of the first two (TIA-102.BACA-B 5.5)
    if (decoded.force && decoded.confirm) {
        if (reason != nullptr)
            *reason = "r-force and r-confirm are both set";
        return false;
    }

    // r-vocodermode is a space separated list of modes, written with a trailing space (TIA-102.BACA-B-2 3.8.4.8)
    const std::string* modes = body.get(R_VOCODER_MODE);
    if (modes != nullptr) {
        bool seen[ISSI_REGISTER_VOCODER_MODES] = { false, false, false };
        size_t start = 0U;
        while (start < modes->length()) {
            size_t end = modes->find(' ', start);
            std::string mode = modes->substr(start, (end == std::string::npos) ? std::string::npos : end - start);
            start = (end == std::string::npos) ? modes->length() : end + 1U;
            if (mode.empty())
                continue;

            if (mode.length() != 1U || mode[0U] < '0' || mode[0U] >= (char)('0' + ISSI_REGISTER_VOCODER_MODES) ||
                seen[mode[0U] - '0']) {
                if (reason != nullptr)
                    *reason = "r-vocodermode lists an unknown or repeated mode";
                return false;
            }

            seen[mode[0U] - '0'] = true;
            decoded.vocoderModes.push_back((uint8_t)(mode[0U] - '0'));
        }

        if (decoded.vocoderModes.empty()) {
            if (reason != nullptr)
                *reason = "r-vocodermode lists no mode";
            return false;
        }
    }

    parameters = decoded;
    return true;
}

/* Writes the register parameters that are away from their default to an X-TIA-P25-ISSI body. */

bool ISSIRegister::encodeParameters(const RegisterParameters& parameters, ISSIParameters& body)
{
    std::string modes;
    for (uint8_t mode : parameters.vocoderModes) {
        if (mode >= ISSI_REGISTER_VOCODER_MODES)
            return false;

        modes += std::to_string(mode) + " ";
    }

    if (parameters.force)
        body.add(R_FORCE, "1");
    if (parameters.confirm)
        body.add(R_CONFIRM, "1");
    if (parameters.presence)
        body.add(R_PRESENCE, "1");
    if (!parameters.roaming)
        body.add(R_ROAMING, "0");
    if (parameters.authentication)
        body.add(R_AUTHENTICATION, "1");
    if (parameters.emergency)
        body.add(R_EMERGENCY, "1");
    if (!modes.empty())
        body.add(R_VOCODER_MODE, modes);

    return true;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Builds the URI naming an object at a domain, as a Contact does. */

ISSIUri ISSIRegister::objectAt(const ISSIUri& object, const ISSIDomain& domain)
{
    if (object.getRadical() == RadicalType::SGID)
        return ISSIUri::sg(object.getWACNId(), object.getSysId(), object.getId(), domain, object.getUser());

    return ISSIUri::su(object.getWACNId(), object.getSysId(), object.getId(), domain, object.getUser());
}
