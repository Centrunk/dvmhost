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
 * @file ISSIUri.h
 * @ingroup p25_issi
 * @file ISSIUri.cpp
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__ISSI_URI_H__)
#define  __P25_ISSI__ISSI_URI_H__

#include "common/Defines.h"
#include "common/p25/issi/ISSIDefines.h"
#include "common/p25/issi/ISSIDomain.h"

#include <string>

namespace p25
{
    namespace issi
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Represents an ISSI SIP URI (TIA-102.BACA-B 3.4.1, TIA-102.BACD-B 3.4):
         *  "sip:" [radical "@"] domain-name [";user=" user-type] [";lr"].
         *
         *  Only the ISSI profile is accepted: the "sip" scheme, an ISSI domain name in place of a host (no IP
         *  address or port), one of the ISSI radicals, and the "user" and "lr" parameters. Any other URI
         *  parameter is skipped on decode and never written. A packet data radical (snc-id) or user type
         *  (TIA-P25-PD-SNC) is refused, as packet data is not supported. A "user" type that cannot name the
         *  radical (TIA-P25-SU on an sg-id, for example) is refused.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API ISSIUri {
        public:
            /**
             * @brief Initializes a new instance of the ISSIUri class, naming "sip:p25dr" with no radical.
             */
            ISSIUri();

            /**
             * @brief Creates a URI with no radical, the form of a REGISTER Request-URI.
             * @param domain Domain name.
             * @returns ISSIUri URI naming the domain alone.
             */
            static ISSIUri domainOnly(const ISSIDomain& domain);
            /**
             * @brief Creates a URI naming an SU by its su-id.
             * @param wacnId SU home WACN ID (20-bit).
             * @param sysId SU home System ID (12-bit).
             * @param unitId Unit ID (24-bit).
             * @param domain Domain name.
             * @param user User type (none, or an SU form).
             * @returns ISSIUri URI naming the SU; encode() refuses it when a field is out of range.
             */
            static ISSIUri su(uint32_t wacnId, uint32_t sysId, uint32_t unitId, const ISSIDomain& domain,
                defines::UserType::E user);
            /**
             * @brief Creates a URI naming an SG by its sg-id.
             * @param wacnId Group home WACN ID (20-bit).
             * @param sysId Group home System ID (12-bit).
             * @param groupId Group ID (16-bit).
             * @param domain Domain name.
             * @param user User type (none, or an SG form).
             * @returns ISSIUri URI naming the SG; encode() refuses it when a field is out of range.
             */
            static ISSIUri sg(uint32_t wacnId, uint32_t sysId, uint32_t groupId, const ISSIDomain& domain,
                defines::UserType::E user);
            /**
             * @brief Creates a URI naming one of the fixed radicals (TIA-P25-Groupcall and the like).
             * @param radical Fixed radical (not NONE, SUID or SGID).
             * @param domain Domain name.
             * @param user User type (none, or TIA-P25-RFSS for TIA-P25-RFSSCapability).
             * @param looseRoute True, to add the "lr" parameter (Route and Record-Route).
             * @returns ISSIUri URI naming the fixed radical.
             */
            static ISSIUri named(defines::RadicalType::E radical, const ISSIDomain& domain, defines::UserType::E user,
                bool looseRoute);

            /**
             * @brief Decodes an ISSI SIP URI.
             * @param[in] text URI text, without angle brackets or header parameters.
             * @returns bool True, if the text is a well formed ISSI SIP URI; otherwise false, and this instance
             *  is left unchanged.
             */
            bool decode(const std::string& text);
            /**
             * @brief Encodes this ISSI SIP URI.
             * @param[out] text URI text.
             * @returns bool True, if every field is in range and consistent and the URI was written; otherwise
             *  false, and text is left unchanged.
             */
            bool encode(std::string& text) const;

            /**
             * @brief Compares two ISSI SIP URIs by radical, identifiers, domain, user type and "lr".
             * @param other URI to compare.
             * @returns bool True, if both name the same thing in the same way; otherwise false.
             */
            bool operator==(const ISSIUri& other) const;
            /**
             * @brief Compares two ISSI SIP URIs by radical, identifiers, domain, user type and "lr".
             * @param other URI to compare.
             * @returns bool True, if the URIs differ; otherwise false.
             */
            bool operator!=(const ISSIUri& other) const { return !(*this == other); }

        public:
            /**
             * @brief Radical (user part) of the URI.
             */
            DECLARE_RO_PROPERTY(defines::RadicalType::E, radical, Radical);
            /**
             * @brief WACN ID of the su-id or sg-id radical (20-bit); 0 for any other radical.
             */
            DECLARE_RO_PROPERTY(uint32_t, wacnId, WACNId);
            /**
             * @brief System ID of the su-id or sg-id radical (12-bit); 0 for any other radical.
             */
            DECLARE_RO_PROPERTY(uint32_t, sysId, SysId);
            /**
             * @brief Unit ID (24-bit) of an su-id or Group ID (16-bit) of an sg-id; 0 for any other radical.
             */
            DECLARE_RO_PROPERTY(uint32_t, id, Id);
            /**
             * @brief Domain name of the URI.
             */
            DECLARE_RO_PROPERTY(ISSIDomain, domain, Domain);
            /**
             * @brief Value of the "user" URI parameter.
             */
            DECLARE_RO_PROPERTY(defines::UserType::E, user, User);
            /**
             * @brief True, if the URI carries the "lr" parameter.
             */
            DECLARE_RO_PROPERTY(bool, looseRoute, LooseRoute);
        };
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__ISSI_URI_H__
