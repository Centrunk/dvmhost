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
 * @file ISSIParameters.h
 * @ingroup p25_issi
 * @file ISSIParameters.cpp
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__ISSI_PARAMETERS_H__)
#define  __P25_ISSI__ISSI_PARAMETERS_H__

#include "common/Defines.h"
#include "common/p25/issi/ISSIDefines.h"

#include <string>
#include <vector>

namespace p25
{
    namespace issi
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Represents the parameters of an application/x-tia-p25-issi body (TIA-102.BACA-B-2 3.5.7, 3.8):
         *  an ordered list of name:value lines carrying a service profile, RFSS capabilities, register parameters
         *  or call parameters.
         *
         *  Decoding accepts long and compact parameter names in any case and stores the long name (any other name
         *  in lower case); lines ending in CRLF or in a bare LF, or a last line with no line ending; and empty
         *  lines. White space around the name and the value is removed. A name may repeat, as r-adjsite does.
         *
         *  Encoding writes each parameter as name:value and CRLF, with the name and the value as stored. B-2
         *  requires a space after the colon of u-authparm and a trailing space on the r-vmodecap and r-vocodermode
         *  lists; the caller writes those spaces into the value. No value is checked against its parameter here.
         *
         *  The u-authparm value holds authentication keys; it must never be logged.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API ISSIParameters {
        public:
            /**
             * @brief Represents one parameter line.
             * @ingroup p25_issi
             */
            struct Parameter {
                std::string name;                       //!< Parameter name; the long form for the known parameters
                std::string value;                      //!< Parameter value
            };

            /**
             * @brief Initializes a new instance of the ISSIParameters class, with no parameters.
             */
            ISSIParameters();

            /**
             * @brief Decodes the parameters of an X-TIA-P25-ISSI body.
             * @param content Body bytes.
             * @param[out] reason When not null, set on failure to a static text naming the fault; never freed.
             * @returns bool True, if every non-empty line is a well formed parameter and there are at most
             *  ISSI_BODY_MAX_PARAMETERS; otherwise false, and this instance is left unchanged.
             */
            bool decode(const std::string& content, const char** reason = nullptr);
            /**
             * @brief Encodes these parameters as an X-TIA-P25-ISSI body.
             * @param[out] content Body bytes; empty when there are no parameters.
             * @returns bool True, if every name is a token and every value can be written on one line; otherwise
             *  false, and content is left unchanged.
             */
            bool encode(std::string& content) const;

            /**
             * @brief Appends a parameter.
             * @param name Parameter name; a compact or differently cased known name is stored in long form.
             * @param value Parameter value.
             */
            void add(const std::string& name, const std::string& value);
            /**
             * @brief Removes every instance of a parameter.
             * @param name Parameter name, in any form.
             */
            void remove(const std::string& name);
            /**
             * @brief Gets the value of the first instance of a parameter.
             * @param name Parameter name, in any form.
             * @returns const std::string* Value of the first instance, or nullptr when the parameter is absent;
             *  valid until the parameter list next changes.
             */
            const std::string* get(const std::string& name) const;
            /**
             * @brief Gets the values of every instance of a parameter, in body order.
             * @param name Parameter name, in any form.
             * @returns std::vector<std::string> Values of every instance; empty when the parameter is absent.
             */
            std::vector<std::string> getAll(const std::string& name) const;

            /**
             * @brief Gets every parameter, in body order.
             * @returns const std::vector<Parameter>& Parameters.
             */
            const std::vector<Parameter>& parameters() const { return m_parameters; }

            /**
             * @brief Maps a parameter name to the form it is stored in: a compact or differently cased known name
             *  becomes its long form (TIA-102.BACA-B-2 3.8), and any other name becomes lower case.
             * @param name Parameter name.
             * @returns std::string Stored form of the name.
             */
            static std::string canonicalName(const std::string& name);

        private:
            std::vector<Parameter> m_parameters;        //!< Parameters, in body order
        };
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__ISSI_PARAMETERS_H__
