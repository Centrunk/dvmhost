// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Modem Host Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @file ISP_UU_ANS_RSP.h
 * @ingroup host_p25_tsbk
 * @file ISP_UU_ANS_RSP.cpp
 * @ingroup host_p25_tsbk
 */
#if !defined(__P25_LC_TSBK__ISP_UU_ANS_RSP_H__)
#define  __P25_LC_TSBK__ISP_UU_ANS_RSP_H__

#include "Defines.h"
#include "common/p25/lc/tsbk/IOSP_UU_ANS.h"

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
             * @brief Implements the inbound layout of the Unit-to-Unit Answer Response, so a response received on
             *  RF can be rebuilt for the network with the answer response octet and the parties' network identities.
             *  The common IOSP_UU_ANS encoder writes the outbound answer request, which has no answer response.
             * @ingroup host_p25_tsbk
             */
            class HOST_SW_API ISP_UU_ANS_RSP : public IOSP_UU_ANS {
            public:
                /**
                 * @brief Initializes a new instance of the ISP_UU_ANS_RSP class.
                 */
                ISP_UU_ANS_RSP();

                /**
                 * @brief Encode a trunking signalling block.
                 *  Octet 2 carries the service options, octet 3 the answer response, octets 4 - 6 the target (calling)
                 *  unit and octets 7 - 9 the source (answering) unit.
                 * @param[out] data Buffer to encode a TSBK.
                 * @param rawTSBK Flag indicating whether or not the output buffer is raw.
                 * @param noTrellis Flag indicating whether or not the encoded data should be Trellis encoded.
                 */
                void encode(uint8_t* data, bool rawTSBK = false, bool noTrellis = false) override;

                /**
                 * @brief Returns a string that represents the current TSBK.
                 * @param isp Flag indicating the inbound form is wanted (always reported as inbound).
                 * @returns std::string String representation of the TSBK.
                 */
                std::string toString(bool isp = false) override;
            };
        } // namespace tsbk
    } // namespace lc
} // namespace p25

#endif // __P25_LC_TSBK__ISP_UU_ANS_RSP_H__
