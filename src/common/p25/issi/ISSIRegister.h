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
 * @file ISSIRegister.h
 * @ingroup p25_issi
 * @file ISSIRegister.cpp
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__ISSI_REGISTER_H__)
#define  __P25_ISSI__ISSI_REGISTER_H__

#include "common/Defines.h"
#include "common/p25/issi/ISSIDefines.h"
#include "common/p25/issi/ISSIDomain.h"
#include "common/p25/issi/ISSIParameters.h"
#include "common/p25/issi/ISSIUri.h"
#include "common/p25/issi/SIPHeaderFields.h"
#include "common/p25/issi/SIPMessage.h"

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
         * @brief Implements the SIP REGISTER rules of ISSI mobility management (TIA-102.BACA-B 5, with the
         *  TIA-102.BACA-B-2 general requirements of 5.5): reading a received REGISTER as one of its three variants,
         *  and building REGISTER requests, their 200 (OK) responses and their failure responses.
         *
         *  The variant is told apart by the Contact and Expires header fields alone (TIA-102.BACA-B 5.2). Which of
         *  the two procedures a Register-Query or Register-Deregister belongs to depends on the roles of the two
         *  RFSSs for the object, which the caller knows and this class does not.
         *
         *  A 200 (OK) carries one binding, never all of them, and its Contact names the responding RFSS, contrary
         *  to RFC 3261 10.3 (TIA-102.BACA-B-2 5.5 general requirements 9 and 10).
         *
         *  Bodies are never logged: a 200 (OK) to a unit registration may carry u-authparm, which holds
         *  authentication keys.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API ISSIRegister {
        public:
            /**
             * @brief Holds the register parameters of an X-TIA-P25-ISSI body (TIA-102.BACA-B 3.8.4), each at its
             *  default when absent.
             * @ingroup p25_issi
             */
            struct RegisterParameters {
                bool force;                             //!< r-force: a Forced Home Query; default false
                bool confirm;                           //!< r-confirm: a Confirmed Home Query; default false
                bool presence;                          //!< r-presence: SU presence confirmed; default false
                bool roaming;                           //!< r-roaming: Home Deregistration because the object
                                                        //!<  roamed; default true
                bool authentication;                    //!< r-authentication: the SU was authenticated; default
                                                        //!<  false
                bool emergency;                         //!< r-emergency: the SU registers in emergency mode;
                                                        //!<  default false
                std::vector<uint8_t> vocoderModes;      //!< r-vocodermode: modes in order of preference, 0 full
                                                        //!<  rate, 1 half rate, 2 native; empty when absent

                /**
                 * @brief Initializes a new instance of the RegisterParameters structure, every parameter at its
                 *  default.
                 */
                RegisterParameters();
            };

            /**
             * @brief Initializes a new instance of the ISSIRegister class, an empty Register-Query.
             */
            ISSIRegister();

            /**
             * @brief Reads a received REGISTER request (TIA-102.BACA-B 5.2 and Table 41). The Request-URI must name
             *  an RFSS domain alone; From and To must name the same SU or SG, or another mobility object, at
             *  "p25dr"; a Contact must name that object at an RFSS domain; and the Contact and Expires must make
             *  one of the three variants. A body with no Content-Type, or of type X-TIA-P25-ISSI, is read for its
             *  register parameters.
             * @param[in] request Received request.
             * @param[out] failureStatus On failure, the status to answer with: 400 (Bad Request) for a malformed
             *  request, 415 (Unsupported Media Type) for a body of another type, or 488 (Not Acceptable Here) for a
             *  body or register parameter that does not decode (TIA-102.BACA-B Annex A).
             * @param[out] reason When not null, set on failure to a static text naming the fault; never freed.
             * @returns bool True, if the request was read; otherwise false, and this instance is left unchanged.
             */
            bool decode(const SIPMessage& request, uint16_t& failureStatus, const char** reason = nullptr);

            /**
             * @brief Tests whether the object is an SU or an SG, the only objects supported. A REGISTER for any
             *  other object is answered with GEN_PROC_UNSUPPORTED.
             * @returns bool True, if the object is an SU or an SG; otherwise false.
             */
            bool isSupportedObject() const;

            /**
             * @brief Builds a REGISTER request (TIA-102.BACA-B 5.2 and Table 41).
             * @param type Variant.
             * @param target Domain of the RFSS the request is for, which becomes the Request-URI.
             * @param object Object: an SU or SG URI at "p25dr", which becomes From and To.
             * @param serving Domain of the serving RFSS, which names the object in the Contact; not used for a
             *  Register-Query.
             * @param expires Expires value of a Register-Register; must not be 0. Not used by the other variants.
             * @param via Via header value, with a new branch.
             * @param callId Call-ID.
             * @param fromTag From tag.
             * @param cseq CSeq number.
             * @param parameters Register parameters; only those away from their default are written.
             * @param[out] request Request.
             * @returns bool True, if the request was built; otherwise false, and request is left unchanged.
             */
            static bool makeRequest(defines::RegisterType::E type, const ISSIDomain& target, const ISSIUri& object,
                const ISSIDomain& serving, uint32_t expires, const std::string& via, const std::string& callId,
                const std::string& fromTag, uint32_t cseq, const RegisterParameters& parameters,
                SIPMessage& request);
            /**
             * @brief Builds the 200 (OK) to this REGISTER (TIA-102.BACA-B Table 42, TIA-102.BACA-B-2 5.5 general
             *  requirements 9 and 10). The answer to a Register-Register carries a Contact, the answer to a
             *  Register-Query carries one when the caller asks, and the answer to a Register-Deregister carries
             *  none. Any Contact names the object at the responding RFSS's domain.
             * @param request REGISTER request, read by decode().
             * @param responder Domain of the responding RFSS.
             * @param withContact True, for the answer to a Register-Query to carry a Contact: a Serving Query
             *  answered for an object registered by the querier, or a Home Query answered by a serving RFSS.
             * @param expires Expires value; must not be 0 for a Register-Register or Register-Query, and is not used
             *  for a Register-Deregister, whose answer carries 0.
             * @param toTag To tag.
             * @param body X-TIA-P25-ISSI body (a service profile, register parameters, or both); empty for none.
             * @param[out] response Response.
             * @returns bool True, if the response was built; otherwise false, and response is left unchanged.
             */
            bool makeOk(const SIPMessage& request, const ISSIDomain& responder, bool withContact, uint32_t expires,
                const std::string& toTag, const ISSIParameters& body, SIPMessage& response) const;
            /**
             * @brief Builds a response carrying a P25 condition code in a Warning (TIA-102.BACA-B-2 3.5.18 and
             *  Table 24), with the status the code is paired with.
             * @param request Request to answer.
             * @param conditionCode Condition code; one of the mobility management codes, or GEN_PROC_UNSUPPORTED.
             * @param responder Domain of the responding RFSS, where the condition occurred.
             * @param role Role of the responding RFSS; WarningRole::NONE for none.
             * @param toTag To tag; empty to leave the To as received.
             * @param[out] response Response.
             * @returns bool True, if the response was built; otherwise false, for a code with no fixed status, and
             *  response is left unchanged.
             */
            static bool makeFailure(const SIPMessage& request, defines::ConditionCode::E conditionCode,
                const ISSIDomain& responder, defines::WarningRole::E role, const std::string& toTag,
                SIPMessage& response);

            /**
             * @brief Gets the SIP status a condition code is answered with (TIA-102.BACA-B-2 Table 24).
             * @param conditionCode Condition code.
             * @returns uint16_t 403, 404 or 183; 0 for a code with no fixed status.
             */
            static uint16_t statusOf(defines::ConditionCode::E conditionCode);
            /**
             * @brief Gets the condition text of a condition code (TIA-102.BACA-B-2 Table 24).
             * @param conditionCode Condition code.
             * @returns const char* Static condition text; empty for a code with no fixed text.
             */
            static const char* textOf(defines::ConditionCode::E conditionCode);

            /**
             * @brief Reads the first P25 condition carried by a response's Warning header fields.
             * @param[in] response Response.
             * @param[out] warning Warning element carrying the condition.
             * @returns bool True, if a Warning element carries a P25 condition; otherwise false, and warning is
             *  left unchanged.
             */
            static bool readCondition(const SIPMessage& response, SIPWarning& warning);
            /**
             * @brief Reads the Expires header field of a message.
             * @param[in] message Message.
             * @param[out] present True, if the message carries an Expires.
             * @param[out] expires Expires value, in seconds; 0 when absent.
             * @returns bool True, if there is at most one Expires and it is a decimal number of at most 32 bits;
             *  otherwise false, and present and expires are left unchanged.
             */
            static bool readExpires(const SIPMessage& message, bool& present, uint32_t& expires);
            /**
             * @brief Reads the Contact header field of a message as one ISSI name-addr.
             * @param[in] message Message.
             * @param[out] present True, if the message carries a Contact.
             * @param[out] contact Contact URI; left unchanged when absent.
             * @returns bool True, if there is at most one Contact and it is one ISSI name-addr; otherwise false,
             *  and present and contact are left unchanged.
             */
            static bool readContact(const SIPMessage& message, bool& present, ISSIUri& contact);
            /**
             * @brief Reads register parameters from an X-TIA-P25-ISSI body (TIA-102.BACA-B 3.8.4). Booleans must
             *  be 0 or 1, r-force and r-confirm must not both be 1, and r-vocodermode must list modes 0 to 2 once
             *  each at most. Parameters other than register parameters are left for the caller.
             * @param[in] body Body parameters.
             * @param[out] parameters Register parameters.
             * @param[out] reason When not null, set on failure to a static text naming the fault; never freed.
             * @returns bool True, if every register parameter present has a valid value; otherwise false, and
             *  parameters is left unchanged.
             */
            static bool decodeParameters(const ISSIParameters& body, RegisterParameters& parameters,
                const char** reason = nullptr);
            /**
             * @brief Writes the register parameters that are away from their default to an X-TIA-P25-ISSI body,
             *  each in long form; r-vocodermode with the trailing space TIA-102.BACA-B-2 requires.
             * @param[in] parameters Register parameters.
             * @param[in,out] body Body parameters, to which they are appended.
             * @returns bool True, if every vocoder mode is 0 to 2; otherwise false, and body is left unchanged.
             */
            static bool encodeParameters(const RegisterParameters& parameters, ISSIParameters& body);

            /**
             * @brief Gets the register parameters of the request.
             * @returns const RegisterParameters& Register parameters.
             */
            const RegisterParameters& parameters() const { return m_parameters; }

        public:
            /**
             * @brief Variant of the request.
             */
            DECLARE_RO_PROPERTY(defines::RegisterType::E, type, Type);
            /**
             * @brief Domain of the RFSS the request is for, from its Request-URI.
             */
            DECLARE_RO_PROPERTY(ISSIDomain, target, Target);
            /**
             * @brief Object of the request, from its To: an SU, SG or other object at "p25dr".
             */
            DECLARE_RO_PROPERTY(ISSIUri, object, Object);
            /**
             * @brief Contact of the request, naming the serving RFSS; "sip:p25dr" for a Register-Query.
             */
            DECLARE_RO_PROPERTY(ISSIUri, contact, Contact);
            /**
             * @brief Expires value of the request, in seconds; 0 for a Register-Query or Register-Deregister.
             */
            DECLARE_RO_PROPERTY(uint32_t, expires, Expires);

        private:
            RegisterParameters m_parameters;            //!< Register parameters of the request

            /**
             * @brief Builds the URI naming an object at a domain, as a Contact does.
             * @param object Object URI.
             * @param domain Domain of the RFSS.
             * @returns ISSIUri Object URI at that domain.
             */
            static ISSIUri objectAt(const ISSIUri& object, const ISSIDomain& domain);
        };
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__ISSI_REGISTER_H__
