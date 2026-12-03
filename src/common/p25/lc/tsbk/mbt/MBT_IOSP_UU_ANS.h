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
 * @file MBT_IOSP_UU_ANS.h
 * @ingroup p25_ambt
 * @file MBT_IOSP_UU_ANS.cpp
 * @ingroup p25_ambt
 */
#if !defined(__P25_LC_TSBK__MBT_IOSP_UU_ANS_H__)
#define  __P25_LC_TSBK__MBT_IOSP_UU_ANS_H__

#include "common/Defines.h"
#include "common/p25/lc/AMBT.h"

namespace p25
{
    namespace lc
    {
        namespace tsbk
        {
            // ---------------------------------------------------------------------------
            //  Class Declaration
            // ---------------------------------------------------------------------------

            /**
             * @brief Implements UU ANS RSP - Unit-to-Unit Voice Service Answer Response (ISP, Extended
             *  Addressing Format, TIA-102.AABC-D 4.1.3.2) and UU ANS REQ - Unit-to-Unit Answer Request
             *  (OSP, Extended Addressing Format, TIA-102.AABC-D 4.2.4.2).
             *
             *  An encoded answer request takes the called unit as the destination ID and the calling
             *  unit's home identity from setSourceIdentity(). A decoded answer response reports the
             *  called (answering) unit as the source ID and the calling unit's home WACN ID, System ID
             *  and Unit ID as the Network ID, System ID and destination ID.
             * @ingroup p25_ambt
             */
            class DVM_COMMON_API MBT_IOSP_UU_ANS : public AMBT {
            public:
                /**
                 * @brief Initializes a new instance of the MBT_IOSP_UU_ANS class.
                 */
                MBT_IOSP_UU_ANS();

                /**
                 * @brief Decode a alternate trunking signalling block (answer response, ISP).
                 *  On success, the source ID is the called (answering) unit's address from the header,
                 *  the Network ID, System ID and destination ID are the calling unit's WACN ID,
                 *  System ID and Unit ID, and the response is the Answer Response value.
                 * @param[in] dataHeader P25 PDU data header
                 * @param[in] blocks P25 PDU data blocks
                 * @returns bool True, if AMBT decoded, otherwise false.
                 */
                bool decodeMBT(const data::DataHeader& dataHeader, const data::DataBlock* blocks) override;
                /**
                 * @brief Encode a alternate trunking signalling block (answer request, OSP).
                 *  The header Target Address is the destination ID (the called unit); the data block
                 *  carries the calling unit's identity set by setSourceIdentity().
                 * @param[out] dataHeader P25 PDU data header
                 * @param[out] pduUserData P25 PDU user data; at least one data block (12 bytes).
                 */
                void encodeMBT(data::DataHeader& dataHeader, uint8_t* pduUserData) override;

                /**
                 * @brief Sets the full home identity of the calling unit named by an answer request.
                 * @param netId Calling unit home WACN ID (20-bit).
                 * @param sysId Calling unit home System ID (12-bit).
                 * @param unitId Calling unit Unit ID within its home system (24-bit).
                 */
                void setSourceIdentity(uint32_t netId, uint32_t sysId, uint32_t unitId);

                /**
                 * @brief Returns a string that represents the current AMBT.
                 * @param isp Flag indicating whether the AMBT is an inbound (ISP) message.
                 * @returns std::string String representation of the AMBT.
                 */
                std::string toString(bool isp = false) override;
            };
        } // namespace tsbk
    } // namespace lc
} // namespace p25

#endif // __P25_LC_TSBK__MBT_IOSP_UU_ANS_H__
