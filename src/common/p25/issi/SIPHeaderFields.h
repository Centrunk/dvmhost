// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
/**
 * @file SIPHeaderFields.h
 * @ingroup p25_issi
 * @file SIPHeaderFields.cpp
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__SIP_HEADER_FIELDS_H__)
#define  __P25_ISSI__SIP_HEADER_FIELDS_H__

#include "common/Defines.h"
#include "common/p25/issi/ISSIDefines.h"
#include "common/p25/issi/ISSIDomain.h"
#include "common/p25/issi/ISSIUri.h"

#include <string>

namespace p25
{
    namespace issi
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Represents the value of a CSeq header (RFC 3261 20.16): a sequence number and a method.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPCSeq {
        public:
            /**
             * @brief Initializes a new instance of the SIPCSeq class, sequence 0 with no method.
             */
            SIPCSeq();

            /**
             * @brief Creates a CSeq value.
             * @param number Sequence number (below 2^31, RFC 3261 8.1.1.5).
             * @param method Method token (case-sensitive).
             * @returns SIPCSeq CSeq value; encode() refuses it when a field is invalid.
             */
            static SIPCSeq make(uint32_t number, const std::string& method);

            /**
             * @brief Decodes a CSeq header value.
             * @param[in] text Header value.
             * @returns bool True, if the value is well formed; otherwise false, and this instance is left unchanged.
             */
            bool decode(const std::string& text);
            /**
             * @brief Encodes this CSeq header value.
             * @param[out] text Header value.
             * @returns bool True, if every field is valid and the value was written; otherwise false, and text is
             *  left unchanged.
             */
            bool encode(std::string& text) const;

        public:
            /**
             * @brief Sequence number (below 2^31).
             */
            DECLARE_RO_PROPERTY(uint32_t, number, Number);
            /**
             * @brief Method token (case-sensitive).
             */
            DECLARE_RO_PROPERTY(std::string, method, Method);
        };

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Represents one Via header element in the ISSI form (TIA-102.BACA-B 3.5.17):
         *  "SIP/2.0/UDP" SP rfss-domain ";branch=" branch, with no port. Parameters other than the branch are
         *  skipped on decode and never written.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPVia {
        public:
            /**
             * @brief Initializes a new instance of the SIPVia class, with the bare domain and no branch.
             */
            SIPVia();

            /**
             * @brief Creates a Via element.
             * @param domain Domain name of the RFSS sending the request.
             * @param branch Branch parameter, starting with the RFC 3261 magic cookie.
             * @returns SIPVia Via element; encode() refuses it when a field is invalid.
             */
            static SIPVia make(const ISSIDomain& domain, const std::string& branch);

            /**
             * @brief Decodes one Via header element.
             * @param[in] text Header element.
             * @returns bool True, if the element is in the ISSI form; otherwise false, and this instance is left
             *  unchanged.
             */
            bool decode(const std::string& text);
            /**
             * @brief Encodes this Via header element.
             * @param[out] text Header element.
             * @returns bool True, if every field is valid and the element was written; otherwise false, and text is
             *  left unchanged.
             */
            bool encode(std::string& text) const;

        public:
            /**
             * @brief Domain name of the RFSS that sent the request.
             */
            DECLARE_RO_PROPERTY(ISSIDomain, domain, Domain);
            /**
             * @brief Branch parameter, kept exactly as received (compared case-sensitively).
             */
            DECLARE_RO_PROPERTY(std::string, branch, Branch);
        };

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Represents a From, To, Contact, Route or Record-Route header element in the ISSI form
         *  (TIA-102.BACA-B 3.5): an optional display name, "<" ISSI SIP URI ">", and header parameters.
         *  The URI must be in angle brackets, as every ISSI form writes it. Only the tag parameter is kept; any
         *  other header parameter is skipped on decode and never written.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPNameAddr {
        public:
            /**
             * @brief Initializes a new instance of the SIPNameAddr class, naming "sip:p25dr" with no tag.
             */
            SIPNameAddr();

            /**
             * @brief Creates a name-addr element.
             * @param uri ISSI SIP URI.
             * @param tag Tag parameter; empty for none.
             * @returns SIPNameAddr Name-addr element; encode() refuses it when a field is invalid.
             */
            static SIPNameAddr make(const ISSIUri& uri, const std::string& tag);

            /**
             * @brief Decodes one name-addr header element.
             * @param[in] text Header element.
             * @returns bool True, if the element is in the ISSI form; otherwise false, and this instance is left
             *  unchanged.
             */
            bool decode(const std::string& text);
            /**
             * @brief Encodes this name-addr header element, without a display name.
             * @param[out] text Header element.
             * @returns bool True, if every field is valid and the element was written; otherwise false, and text is
             *  left unchanged.
             */
            bool encode(std::string& text) const;

        public:
            /**
             * @brief ISSI SIP URI of the element.
             */
            DECLARE_RO_PROPERTY(ISSIUri, uri, Uri);
            /**
             * @brief Tag parameter, kept exactly as received; empty when absent.
             */
            DECLARE_RO_PROPERTY(std::string, tag, Tag);
        };

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Represents one Warning header element carrying a P25 condition code (TIA-102.BACA-B-2 3.5.18):
         *  399 SP rfss-name "p25dr" SP DQUOTE "TIA-P25-ISSI-" 2HEX [": " text] [": " role] DQUOTE.
         *  Any other warning is not an ISSI condition and is refused on decode; the caller may ignore it.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPWarning {
        public:
            /**
             * @brief Initializes a new instance of the SIPWarning class, condition code 0 with no text or role.
             */
            SIPWarning();

            /**
             * @brief Creates a Warning element.
             * @param domain Domain name of the RFSS where the condition occurred (an rfss-name).
             * @param conditionCode P25 condition code.
             * @param conditionText Condition text; empty for none. It may hold no colon, quote or backslash.
             * @param role Role of the RFSS in the transaction; NONE for none.
             * @returns SIPWarning Warning element; encode() refuses it when a field is invalid.
             */
            static SIPWarning make(const ISSIDomain& domain, uint8_t conditionCode, const std::string& conditionText,
                defines::WarningRole::E role);

            /**
             * @brief Decodes one Warning header element.
             * @param[in] text Header element.
             * @returns bool True, if the element carries an ISSI condition; otherwise false, and this instance is
             *  left unchanged.
             */
            bool decode(const std::string& text);
            /**
             * @brief Encodes this Warning header element.
             * @param[out] text Header element.
             * @returns bool True, if every field is valid and the element was written; otherwise false, and text is
             *  left unchanged.
             */
            bool encode(std::string& text) const;

        public:
            /**
             * @brief Domain name of the RFSS where the condition occurred.
             */
            DECLARE_RO_PROPERTY(ISSIDomain, domain, Domain);
            /**
             * @brief P25 condition code.
             */
            DECLARE_RO_PROPERTY(uint8_t, conditionCode, ConditionCode);
            /**
             * @brief Condition text; empty when absent.
             */
            DECLARE_RO_PROPERTY(std::string, conditionText, ConditionText);
            /**
             * @brief Role of the RFSS in the transaction; NONE when absent.
             */
            DECLARE_RO_PROPERTY(defines::WarningRole::E, role, Role);
        };

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Represents the value of an ISSI Priority header (TIA-102.BACA-B 3.5.13): an integer of 1 or more
         *  (higher is more urgent) followed by ";e" for an emergency call or ";a" for any other call.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPPriority {
        public:
            /**
             * @brief Initializes a new instance of the SIPPriority class, priority 1 of a non-emergency call.
             */
            SIPPriority();

            /**
             * @brief Creates a Priority value.
             * @param value Priority (1 - ISSI_SIP_PRIORITY_MAX).
             * @param emergency True, for an emergency call.
             * @returns SIPPriority Priority value; encode() refuses it when the priority is out of range.
             */
            static SIPPriority make(uint32_t value, bool emergency);

            /**
             * @brief Decodes a Priority header value.
             * @param[in] text Header value.
             * @returns bool True, if the value is in the ISSI form; otherwise false, and this instance is left
             *  unchanged.
             */
            bool decode(const std::string& text);
            /**
             * @brief Encodes this Priority header value.
             * @param[out] text Header value.
             * @returns bool True, if the priority is in range and the value was written; otherwise false, and text
             *  is left unchanged.
             */
            bool encode(std::string& text) const;

        public:
            /**
             * @brief Priority (1 - ISSI_SIP_PRIORITY_MAX); higher is more urgent.
             */
            DECLARE_RO_PROPERTY(uint32_t, value, Value);
            /**
             * @brief True, for an emergency call, which outranks every other call.
             */
            DECLARE_RO_PROPERTY(bool, emergency, Emergency);
        };
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__SIP_HEADER_FIELDS_H__
