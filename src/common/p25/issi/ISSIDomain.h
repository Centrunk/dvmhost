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
 * @file ISSIDomain.h
 * @ingroup p25_issi
 * @file ISSIDomain.cpp
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__ISSI_DOMAIN_H__)
#define  __P25_ISSI__ISSI_DOMAIN_H__

#include "common/Defines.h"
#include "common/p25/issi/ISSIDefines.h"

#include <string>

namespace p25
{
    namespace issi
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Represents an ISSI domain name (TIA-102.BACA-B 3.4.1.1): "p25dr" alone, a system-name
         *  ("sss.wwwww.p25dr") or an rfss-name ("rr.sss.wwwww.p25dr", "rrrr.sss.wwwww.p25dr" above 255).
         *  Hexadecimal digits are written in upper case and read in either case (TIA-102.BACA-B-2 3.1).
         * @ingroup p25_issi
         */
        class DVM_COMMON_API ISSIDomain {
        public:
            /**
             * @brief Initializes a new instance of the ISSIDomain class, naming "p25dr" alone.
             */
            ISSIDomain();

            /**
             * @brief Creates a system-name.
             * @param wacnId WACN ID (20-bit).
             * @param sysId System ID (12-bit).
             * @returns ISSIDomain System-name; encode() refuses it when a field is out of range.
             */
            static ISSIDomain system(uint32_t wacnId, uint32_t sysId);
            /**
             * @brief Creates an rfss-name.
             * @param wacnId WACN ID (20-bit).
             * @param sysId System ID (12-bit).
             * @param rfssId RFSS ID (1 - 65535, never $FF).
             * @returns ISSIDomain Rfss-name; encode() refuses it when a field is out of range or reserved.
             */
            static ISSIDomain rfss(uint32_t wacnId, uint32_t sysId, uint32_t rfssId);

            /**
             * @brief Decodes an ISSI domain name.
             * @param[in] text Domain name text, without a scheme, user part or parameters.
             * @returns bool True, if the text is a well formed ISSI domain name; otherwise false, and this
             *  instance is left unchanged.
             */
            bool decode(const std::string& text);
            /**
             * @brief Encodes this ISSI domain name.
             * @param[out] text Domain name text.
             * @returns bool True, if every field is in range and the name was written; otherwise false, and
             *  text is left unchanged.
             */
            bool encode(std::string& text) const;

            /**
             * @brief Compares two ISSI domain names by form and field values.
             * @param other Domain name to compare.
             * @returns bool True, if both name the same domain; otherwise false.
             */
            bool operator==(const ISSIDomain& other) const;
            /**
             * @brief Compares two ISSI domain names by form and field values.
             * @param other Domain name to compare.
             * @returns bool True, if the names differ; otherwise false.
             */
            bool operator!=(const ISSIDomain& other) const { return !(*this == other); }

            /**
             * @brief Writes a value as a fixed number of upper case hexadecimal digits.
             * @param[in,out] text Text the digits are appended to.
             * @param value Value to write; the caller has proven it fits the digit count.
             * @param digits Number of digits to write (1 - 8).
             */
            static void appendHex(std::string& text, uint32_t value, uint32_t digits);
            /**
             * @brief Reads exactly the given number of hexadecimal digits, in either case.
             * @param[in] text Text to read.
             * @param offset Offset of the first digit.
             * @param digits Number of digits to read (1 - 8).
             * @param[out] value Value read.
             * @returns bool True, if the text holds that many hexadecimal digits at the offset; otherwise false.
             */
            static bool readHex(const std::string& text, size_t offset, uint32_t digits, uint32_t& value);

        public:
            /**
             * @brief Form of the domain name.
             */
            DECLARE_RO_PROPERTY(defines::DomainType::E, type, Type);
            /**
             * @brief WACN ID (20-bit); 0 for "p25dr" alone.
             */
            DECLARE_RO_PROPERTY(uint32_t, wacnId, WACNId);
            /**
             * @brief System ID (12-bit); 0 for "p25dr" alone.
             */
            DECLARE_RO_PROPERTY(uint32_t, sysId, SysId);
            /**
             * @brief RFSS ID (1 - 65535, never $FF); 0 unless the form is an rfss-name.
             */
            DECLARE_RO_PROPERTY(uint32_t, rfssId, RFSSId);
        };
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__ISSI_DOMAIN_H__
