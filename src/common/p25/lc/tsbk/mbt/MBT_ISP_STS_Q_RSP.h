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
 * @file MBT_ISP_STS_Q_RSP.h
 * @ingroup p25_ambt
 * @file MBT_ISP_STS_Q_RSP.cpp
 * @ingroup p25_ambt
 */
#if !defined(__P25_LC_TSBK__MBT_ISP_STS_Q_RSP_H__)
#define  __P25_LC_TSBK__MBT_ISP_STS_Q_RSP_H__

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
             * @brief Implements STS Q RSP - Status Query Response (ISP, Extended Format). A decoded response reports
             *  the responding (queried) unit as the source ID and the unit that asked, its target, by its full
             *  identity as the Network ID, System ID and destination ID.
             * @ingroup p25_ambt
             */
            class DVM_COMMON_API MBT_ISP_STS_Q_RSP : public AMBT {
            public:
                /**
                 * @brief Initializes a new instance of the MBT_ISP_STS_Q_RSP class.
                 */
                MBT_ISP_STS_Q_RSP();

                /**
                 * @brief Decode a alternate trunking signalling block.
                 * @param[in] dataHeader P25 PDU data header
                 * @param[in] blocks P25 PDU data blocks
                 * @returns bool True, if AMBT decoded, otherwise false.
                 */
                bool decodeMBT(const data::DataHeader& dataHeader, const data::DataBlock* blocks) override;
                /**
                 * @brief Encode a alternate trunking signalling block. The status query response is an inbound-only
                 *  message; nothing is encoded.
                 * @param[out] dataHeader P25 PDU data header
                 * @param[out] pduUserData P25 PDU user data
                 */
                void encodeMBT(data::DataHeader& dataHeader, uint8_t* pduUserData) override;

                /**
                 * @brief Returns a string that represents the current AMBT.
                 * @param isp Flag indicating the string should name the inbound message.
                 * @returns std::string String representation of the AMBT.
                 */
                std::string toString(bool isp = false) override;

            public:
                /**
                 * @brief Status value: user status in the upper octet and unit status in the lower octet.
                 */
                DECLARE_PROPERTY(uint16_t, statusValue, Status);
            };
        } // namespace tsbk
    } // namespace lc
} // namespace p25

#endif // __P25_LC_TSBK__MBT_ISP_STS_Q_RSP_H__
