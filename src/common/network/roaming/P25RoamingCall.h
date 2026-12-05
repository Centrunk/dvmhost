// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @file P25RoamingCall.h
 * @ingroup network_core
 * @file P25RoamingCall.cpp
 * @ingroup network_core
 */
#if !defined(__P25_ROAMING_CALL_H__)
#define __P25_ROAMING_CALL_H__

#include "common/Defines.h"
#include "common/network/roaming/P25Roaming.h"

#include <cstdint>

namespace network
{
    namespace roaming
    {
        // ---------------------------------------------------------------------------
        //  Constants
        // ---------------------------------------------------------------------------

        /**
         * @addtogroup network_core
         * @{
         */

        /** @brief First ROAMING sub-function reserved for SU-to-SU call control (0x40 - 0x4F). */
        const uint8_t ROAM_CALL_SUBFUNC_FIRST = 0x40U;
        /** @brief Last ROAMING sub-function reserved for SU-to-SU call control (0x40 - 0x4F). */
        const uint8_t ROAM_CALL_SUBFUNC_LAST = 0x4FU;

        /** @brief Total ROAM_CALL_SETUP length in bytes. */
        const uint32_t MSG_ROAM_CALL_SETUP_LEN = 37U;
        /** @brief Total ROAM_CALL_PROGRESS length in bytes. */
        const uint32_t MSG_ROAM_CALL_PROGRESS_LEN = 33U;
        /** @brief Total ROAM_CALL_RESULT length in bytes. */
        const uint32_t MSG_ROAM_CALL_RESULT_LEN = 35U;
        /** @brief Total ROAM_CALL_CONFIRM length in bytes. */
        const uint32_t MSG_ROAM_CALL_CONFIRM_LEN = 33U;
        /** @brief Total ROAM_CALL_RELEASE length in bytes. */
        const uint32_t MSG_ROAM_CALL_RELEASE_LEN = 34U;
        /** @brief Total ROAM_CALL_RELEASE_ACK length in bytes (the octets of the CALL_RELEASE it acknowledges). */
        const uint32_t MSG_ROAM_CALL_RELEASE_ACK_LEN = 34U;
        /** @brief Length in bytes of the call identity every call control message starts with (version, hop count,
         *  segment ID, call ID, originating RFSS and both parties). */
        const uint32_t MSG_ROAM_CALL_IDENTITY_LEN = 32U;
        /** @brief Largest call control message in bytes. */
        const uint32_t MSG_ROAM_CALL_MAX_LEN = 37U;
        static_assert(MSG_ROAM_CALL_MAX_LEN <= MSG_ROAM_ANY_MAX_LEN, "MSG_ROAM_ANY_MAX_LEN must cover call control messages");

        /** @brief CALL_SETUP flags bit 7: the calling side prefers a direct call; clear prefers an availability
         *  check (BACA 3.8.5.3). */
        const uint8_t ROAM_CALL_FLAG_DIRECT = 0x80U;
        /** @brief CALL_SETUP and CALL_RESULT flags bit 6: full duplex (BACA 3.8.5.4); clear is half duplex. */
        const uint8_t ROAM_CALL_FLAG_FULL_DUPLEX = 0x40U;
        /** @brief CALL_SETUP and CALL_RESULT flags bit 5: protected (encrypted) audio (BACA 3.8.5.7). */
        const uint8_t ROAM_CALL_FLAG_PROTECTED = 0x20U;
        /** @brief CALL_SETUP flags bit 4: emergency call (BACA 3.5.13). */
        const uint8_t ROAM_CALL_FLAG_EMERGENCY = 0x10U;
        /** @brief CALL_SETUP flags bit 3: the setup moves an established call to a new serving RFSS (BACA 6.5.3). */
        const uint8_t ROAM_CALL_FLAG_IN_CALL_ROAMING = 0x08U;
        /** @brief CALL_RESULT and CALL_CONFIRM flags bit 7: RF resource available (BACA 3.8.5.2). */
        const uint8_t ROAM_CALL_FLAG_RF_AVAILABLE = 0x80U;

        /** @brief Largest unit-to-unit call priority (BACA 3.8.2.6 u-upri, 1 - 10); 0 means not stated. */
        const uint8_t ROAM_CALL_MAX_PRIORITY = 10U;

        /** @brief Time an FNE waits for any response to a CALL_SETUP it sent, restarted by each CALL_PROGRESS, in
         *  milliseconds (RFC 3261 Timer B, 64 x T1, as BACA 6.4.1.1(1) applies it). */
        const uint32_t ROAM_CALL_SETUP_TIMEOUT_MS = 32000U;
        /** @brief Time an FNE waits for CALL_CONFIRM after relaying a successful CALL_RESULT, in milliseconds
         *  (RFC 3261 Timer H, 64 x T1, for the ACK of a 2xx). */
        const uint32_t ROAM_CALL_CONFIRM_TIMEOUT_MS = 32000U;
        /** @brief Tu2uhangtime: time without voice after which the called home releases an established call, in
         *  milliseconds (BACA 6.5.2.3(16), Annex B Table 58 default). */
        const uint32_t ROAM_CALL_HANG_TIME_MS = 30000U;
        /** @brief Time without voice or call control after which a role other than the called home releases an
         *  established call, in milliseconds (4 x Theartbeat, BACA 7.9.10 and Annex B Table 58). */
        const uint32_t ROAM_CALL_IDLE_TIMEOUT_MS = 40000U;

        /** @} */

        /**
         * @brief SU-to-SU call result and failure codes (TIA-102.BACA-B Table 47, values from 3.5.18).
         * @ingroup network_core
         */
        namespace CallResult {
            /** @brief Result Codes */
            enum E : uint8_t {
                SUCCESS = 0x00U,                        //!< Success
                VCE_NO_RTP = 0x0AU,                     //!< No media resource
                VCE_NO_RF = 0x0BU,                      //!< RF not available within a reasonable time at the called site
                VCE_VOCODER_MODES_UNACCEPTED = 0x0CU,   //!< No offered vocoder mode accepted
                VCE_CALLING_SU_INHIBITED = 0x13U,       //!< Calling SU radio inhibited
                VCE_CALLING_SU_NOT_REG = 0x14U,         //!< Calling SU not registered by the calling serving RFSS
                VCE_CALLED_SU_NOT_REG = 0x15U,          //!< Called SU not registered
                VCE_CALLING_SU_NOT_AUTHOR = 0x16U,      //!< Calling SU not authorized to make this call
                VCE_CALLED_SU_NOT_AUTHOR = 0x17U,       //!< Called SU not authorized to receive this call
                GEN_PROC_UNSUPPORTED = 0x1CU,           //!< Procedure (or role) not supported
                VCE_CALLED_SU_INHIBITED = 0x1DU,        //!< Called SU radio inhibited
                VCE_CALLING_SU_UNKNOWN = 0x1EU,         //!< Calling SUID not known to its home
                VCE_CALLED_SU_UNKNOWN = 0x1FU,          //!< Called SUID not known to its home
                VCE_CALLED_HOME_UNKNOWN = 0x20U,        //!< Called home RFSS unknown or unreachable
                VCE_SU_NOT_REG_BY_CALLED_SERV = 0x23U,  //!< Called serving RFSS has not registered the called SU
                VCE_COLLIDING_CALL = 0x28U,             //!< Colliding call in the opposite direction lost
                VCE_CALLED_SU_BUSY = 0x29U,             //!< Called SU busy or not responding
                VCE_CALLED_SU_REFUSE_CALL = 0x2AU,      //!< Called SU refused the call
                VCE_CANNOT_PROTECT_AUDIO = 0x2BU,       //!< Called SU cannot take protected audio
                VCE_CANNOT_UNPROTECT_AUDIO = 0x2CU,     //!< Called SU cannot take clear audio
                VCE_NO_RF_AT_CALLED_SERV = 0x50U        //!< Provisional: RF temporarily unavailable at the called site
            };
        }

        /**
         * @brief Role a CALL_SETUP asks its receiver to take (BACA 3.5.15, Table 20).
         * @ingroup network_core
         */
        namespace CallRole {
            /** @brief Roles */
            enum E : uint8_t {
                CALLING_SERVING = 0U,                   //!< Host to its FNE: complete the calling serving RFSS
                CALLING_HOME = 1U,                      //!< Home of the calling SU
                CALLED_HOME = 2U,                       //!< Home of the called SU
                CALLED_SERVING = 3U                     //!< Serving RFSS of the called SU (FNE, then its host)
            };
        }

        /**
         * @brief CALL_PROGRESS values (BACA 6.5.2.4(8-9)). Progress is informational: the decoder reads an undefined value
         *  as UNSPECIFIED, so a progress indication from a newer peer still restarts the setup timer.
         * @ingroup network_core
         */
        namespace CallProgress {
            /** @brief Progress */
            enum E : uint8_t {
                UNSPECIFIED = 0U,                       //!< The call progresses in a way not stated (or an undefined value)
                RINGING = 1U,                           //!< Called SU alerted (SIP 180)
                NO_RF_AT_CALLED_SERV = 2U               //!< RF temporarily unavailable at the called site (VCE_NO_RF_AT_CALLED_SERV, 183)
            };
        }

        /**
         * @brief Initial transmitter chosen by the called home (BACA 3.8.5.1).
         * @ingroup network_core
         */
        namespace CallInitialTx {
            /** @brief Initial Transmitter */
            enum E : uint8_t {
                NONE = 0U,                              //!< Not chosen yet
                CALLING = 1U,                           //!< The calling SU transmits first
                CALLED = 2U                             //!< The called SU transmits first
            };
        }

        /**
         * @brief Direction a CALL_RELEASE travels along the call.
         * @ingroup network_core
         */
        namespace CallReleaseDir {
            /** @brief Direction */
            enum E : uint8_t {
                TOWARD_CALLED = 0U,                     //!< From the calling side toward the called side
                TOWARD_CALLING = 1U                     //!< From the called side toward the calling side
            };
        }

        /**
         * @brief CALL_RELEASE reasons (DVM; BACA SIP CANCEL and BYE carry no reason). The reason is informational: the
         *  decoder reads an undefined value as NORMAL, so a release from a newer peer still ends the call.
         * @ingroup network_core
         */
        namespace CallReleaseReason {
            /** @brief Reasons */
            enum E : uint8_t {
                NORMAL = 0U,                            //!< A party ended the call
                CANCEL = 1U,                            //!< The calling side cancelled the setup
                HANG_TIME = 2U,                         //!< Tu2uhangtime expired at the called home
                NO_RESPONSE = 3U,                       //!< A neighbour did not answer in time
                LINK_DOWN = 4U,                         //!< Connectivity to a neighbour was lost
                POLICY = 5U,                            //!< Released by local policy
                ROAMED = 6U                             //!< A party left the serving RFSS the call used
            };
        }

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Decoded SU-to-SU call control message. Fields that a sub-function does not carry are ignored.
         * @ingroup network_core
         */
        struct DVM_COMMON_API CallMessage {
            uint8_t subFunc = 0U;                       //!< ROAMING sub-function (NET_SUBFUNC::ROAM_CALL_*).
            uint8_t version = ROAM_VERSION;             //!< Message version.
            uint8_t hopCount = ROAM_DEFAULT_HOP_COUNT;  //!< Remaining FNE hops.
            uint32_t segmentId = 0U;                    //!< Call segment ID chosen by the sender of the segment's
                                                        //!<  CALL_SETUP (common header transaction ID field).
            uint32_t callId = 0U;                       //!< Call ID chosen by the calling serving RFSS.
            RfssIdentity origin;                        //!< Calling serving RFSS identity (with callId, the call key).
            SUID calling;                               //!< Calling SU.
            SUID called;                                //!< Called SU.
            uint8_t targetRole = 0U;                    //!< Role asked of the receiver (CallRole::E, SETUP).
            uint8_t flags = 0U;                         //!< Flags (ROAM_CALL_FLAG_*; SETUP, RESULT, CONFIRM).
            uint8_t priority = 0U;                      //!< Unit-to-unit priority 1 - 10, 0 not stated (SETUP).
            uint8_t serviceOptions = 0U;                //!< P25 service options of the call request (SETUP).
            uint8_t initialTx = 0U;                     //!< Initial transmitter (CallInitialTx::E; SETUP, RESULT).
            uint8_t progress = 0U;                      //!< Progress (CallProgress::E, PROGRESS).
            uint8_t result = 0U;                        //!< Result (CallResult::E, RESULT).
            uint8_t direction = 0U;                     //!< Release direction (CallReleaseDir::E, RELEASE).
            uint8_t reason = 0U;                        //!< Release reason (CallReleaseReason::E, RELEASE).
        };

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Encodes and decodes the DVM P25 SU-to-SU call control messages (NET_FUNC::ROAMING sub-functions
         *  0x40 - 0x4F). Decoders are bounded: the length is checked before any field is read, every field is range
         *  checked, and outputs are written only on success.
         * @ingroup network_core
         */
        class DVM_COMMON_API P25RoamingCall {
        public:
            /**
             * @brief Gets whether a ROAMING sub-function lies in the call control range.
             * @param subFunc ROAMING sub-function.
             * @returns bool True for 0x40 - 0x4F; otherwise, false.
             */
            static bool isCallSubFunc(uint8_t subFunc);
            /**
             * @brief Gets whether a received ROAMING message belongs to call control: a call control sub-function, or a
             *  ROAM_GEN_RSP rejecting one.
             * @param subFunc ROAMING sub-function.
             * @param[in] data Message bytes.
             * @param length Available length in bytes.
             * @returns bool True if call control must process the message; otherwise, false.
             */
            static bool isCallMessage(uint8_t subFunc, const uint8_t* data, uint32_t length);
            /**
             * @brief Gets the exact length of a call control message.
             * @param subFunc ROAMING sub-function.
             * @returns uint32_t Length in bytes, or 0 for a sub-function that is not a defined call control message.
             */
            static uint32_t messageLength(uint8_t subFunc);
            /**
             * @brief Encodes a call control message.
             * @param msg Message to encode.
             * @param[out] buffer Output buffer.
             * @param bufferLen Output buffer length in bytes.
             * @returns uint32_t Bytes written, or 0 for an unknown sub-function, out-of-range field or short buffer.
             */
            static uint32_t encode(const CallMessage& msg, uint8_t* buffer, uint32_t bufferLen);
            /**
             * @brief Decodes a call control message.
             * @param subFunc ROAMING sub-function from the FNE header.
             * @param[in] data Message bytes.
             * @param length Available length in bytes; must equal messageLength(subFunc).
             * @param[out] msg Decoded message; written only when the result is RoamDecode::OK.
             * @returns RoamDecode::E Decode status.
             */
            static RoamDecode::E decode(uint8_t subFunc, const uint8_t* data, uint32_t length, CallMessage& msg);
            /**
             * @brief Checks whether a result code is a defined SU-to-SU call result (CallResult::E).
             * @param result Result code.
             * @returns bool True if defined; otherwise, false.
             */
            static bool isKnownResult(uint8_t result);

        private:
            /**
             * @brief Checks the fields of a message against their ranges.
             * @param msg Message to check.
             * @returns bool True if every field the sub-function carries is in range; otherwise, false.
             */
            static bool validate(const CallMessage& msg);
        };
    } // namespace roaming
} // namespace network

#endif // __P25_ROAMING_CALL_H__
