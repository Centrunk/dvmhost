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
 * @file MBT_IOSP_UU_VCH.h
 * @ingroup p25_ambt
 * @file MBT_IOSP_UU_VCH.cpp
 * @ingroup p25_ambt
 */
#if !defined(__P25_LC_TSBK__MBT_IOSP_UU_VCH_H__)
#define  __P25_LC_TSBK__MBT_IOSP_UU_VCH_H__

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
             * @brief Implements UU VCH REQ - Unit-to-Unit Voice Service Request (ISP, Extended Format,
             *  TIA-102.AABC-D 4.1.2.2). The extended format conveys the full identity (WACN ID, System ID
             *  and Unit ID) of the target unit. The extended channel grant (OSP) is implemented by
             *  MBT_OSP_UU_VCH_GRANT.
             * @ingroup p25_ambt
             */
            class DVM_COMMON_API MBT_IOSP_UU_VCH : public AMBT {
            public:
                /**
                 * @brief Initializes a new instance of the MBT_IOSP_UU_VCH class.
                 */
                MBT_IOSP_UU_VCH();

                /**
                 * @brief Decode a alternate trunking signalling block.
                 *  On success, the source ID is the requesting unit (header Source Address), and the
                 *  Network ID, System ID and destination ID are the target unit's WACN ID, System ID and
                 *  Unit ID.
                 * @param[in] dataHeader P25 PDU data header
                 * @param[in] blocks P25 PDU data blocks
                 * @returns bool True, if AMBT decoded, otherwise false.
                 */
                bool decodeMBT(const data::DataHeader& dataHeader, const data::DataBlock* blocks) override;
                /**
                 * @brief Encode a alternate trunking signalling block. Not supported; the outbound form
                 *  of this opcode is the extended channel grant implemented by MBT_OSP_UU_VCH_GRANT.
                 * @param[out] dataHeader P25 PDU data header
                 * @param[out] pduUserData P25 PDU user data
                 */
                void encodeMBT(data::DataHeader& dataHeader, uint8_t* pduUserData) override;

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

#endif // __P25_LC_TSBK__MBT_IOSP_UU_VCH_H__
