// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2022,2026 Bryan Biedenkapp, N2PLL
 *
 */
/**
 * @file MBT_IOSP_MSG_UPDT.h
 * @ingroup p25_ambt
 * @file MBT_IOSP_MSG_UPDT.cpp
 * @ingroup p25_ambt
 */
#if !defined(__P25_LC_TSBK__MBT_IOSP_MSG_UPDT_H__)
#define  __P25_LC_TSBK__MBT_IOSP_MSG_UPDT_H__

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
             * @brief Implements MSG UPDT REQ - Message Update Request (ISP) and
             *  MSG UPDT - Message Update (OSP). In both directions the source SU's address is the source ID and the
             *  target SU's address the destination ID; the extended MSG_UPDT also names both SUs by their full
             *  identities (setSrcIdentity(), setDstIdentity()).
             * @ingroup p25_ambt
             */
            class DVM_COMMON_API MBT_IOSP_MSG_UPDT : public AMBT {
            public:
                /**
                 * @brief Initializes a new instance of the MBT_IOSP_MSG_UPDT class.
                 */
                MBT_IOSP_MSG_UPDT();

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
                 * @brief Names the source SU by a full identity other than this site's system and Source Address.
                 *  The Source Address remains the source SU's address at this site: its WUID, or 0 ("No unit") when
                 *  it has none here. Without this call the message names this site's system and the Source Address.
                 * @param netId Source SU's home WACN ID.
                 * @param sysId Source SU's home System ID.
                 * @param unitId Source SU's home Unit ID (Source ID).
                 */
                void setSrcIdentity(uint32_t netId, uint32_t sysId, uint32_t unitId);
                /**
                 * @brief Names the target SU by a full identity other than this site's system and Target Address.
                 *  The Target Address remains the target SU's address at this site: its WUID, or 0 ("No unit") when
                 *  it has none here. Without this call the message names this site's system and the Target Address.
                 * @param netId Target SU's home WACN ID.
                 * @param sysId Target SU's home System ID.
                 * @param unitId Target SU's home Unit ID (Target ID).
                 */
                void setDstIdentity(uint32_t netId, uint32_t sysId, uint32_t unitId);

            public:
                /**
                 * @brief Message value.
                 */
                DECLARE_PROPERTY(uint16_t, messageValue, Message);

            private:
                bool m_srcIdentity;                     //!< Flag indicating the source SU is named by m_srcNetId, m_srcSysId and m_srcUnitId.
                uint32_t m_srcNetId;                    //!< Source SU's home WACN ID.
                uint32_t m_srcSysId;                    //!< Source SU's home System ID.
                uint32_t m_srcUnitId;                   //!< Source SU's home Unit ID.
                bool m_dstIdentity;                     //!< Flag indicating the target SU is named by m_dstNetId, m_dstSysId and m_dstUnitId.
                uint32_t m_dstNetId;                    //!< Target SU's home WACN ID.
                uint32_t m_dstSysId;                    //!< Target SU's home System ID.
                uint32_t m_dstUnitId;                   //!< Target SU's home Unit ID.

                DECLARE_COPY(MBT_IOSP_MSG_UPDT);
            };
        } // namespace tsbk
    } // namespace lc
} // namespace p25

#endif // __P25_LC_TSBK__MBT_IOSP_MSG_UPDT_H__
