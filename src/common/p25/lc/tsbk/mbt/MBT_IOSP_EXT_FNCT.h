// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2022 Bryan Biedenkapp, N2PLL
 *
 */
/**
 * @file MBT_IOSP_EXT_FNCT.h
 * @ingroup p25_ambt
 * @file MBT_IOSP_EXT_FNCT.cpp
 * @ingroup p25_ambt
 */
#if !defined(__P25_LC_TSBK__MBT_IOSP_EXT_FNCT_H__)
#define  __P25_LC_TSBK__MBT_IOSP_EXT_FNCT_H__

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
            //      
            // ---------------------------------------------------------------------------

            /**
             * @brief Implements EXT FNCT RSP - Extended Function Response (ISP) and
             *  EXT FNCT CMD - Extended Function Command (OSP). The source ID is the argument of the extended function
             *  and the destination ID the target SU's address; the extended EXT_FNCT_CMD also names the system of the
             *  argument (setSrcSystem()).
             * @ingroup p25_ambt
             */
            class DVM_COMMON_API MBT_IOSP_EXT_FNCT : public AMBT {
            public:
                /**
                 * @brief Initializes a new instance of the MBT_IOSP_EXT_FNCT class.
                 */
                MBT_IOSP_EXT_FNCT();

                /**
                 * @brief Decode a alternate trunking signalling block.
                 * @param[in] dataHeader P25 PDU data header
                 * @param[in] blocks P25 PDU data blocks
                 * @returns bool True, if AMBT decoded, otherwise false.
                 */
                bool decodeMBT(const data::DataHeader& dataHeader, const data::DataBlock* blocks) override;
                /**
                 * @brief Encode a alternate trunking signalling block.
                 * @param[out] dataHeader P25 PDU data header
                 * @param[out] pduUserData P25 PDU user data
                 */
                void encodeMBT(data::DataHeader& dataHeader, uint8_t* pduUserData) override;

                /**
                 * @brief Returns a string that represents the current AMBT.
                 * @returns std::string String representation of the AMBT.
                 */
                std::string toString(bool isp = false) override;

                /**
                 * @brief Names the system of the source, whose Source ID the argument carries, by a WACN ID and System
                 *  ID other than this site's. Without this call the command names this site's system.
                 * @param netId Source's home WACN ID.
                 * @param sysId Source's home System ID.
                 */
                void setSrcSystem(uint32_t netId, uint32_t sysId);

            public:
                /**
                 * @brief Extended function opcode.
                 */
                DECLARE_PROPERTY(uint32_t, extendedFunction, ExtendedFunction);

            private:
                bool m_srcSystem;                       //!< Flag indicating the source is named by m_srcNetId and m_srcSysId.
                uint32_t m_srcNetId;                    //!< Source's home WACN ID.
                uint32_t m_srcSysId;                    //!< Source's home System ID.

                DECLARE_COPY(MBT_IOSP_EXT_FNCT);
            };
        } // namespace tsbk
    } // namespace lc
} // namespace p25

#endif // __P25_LC_TSBK__MBT_IOSP_EXT_FNCT_H__
