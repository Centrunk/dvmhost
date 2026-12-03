// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2025 Bryan Biedenkapp, N2PLL
 *
 */
/**
 * @file MBT_OSP_UU_VCH_GRANT.h
 * @ingroup p25_ambt
 * @file MBT_OSP_UU_VCH_GRANT.cpp
 * @ingroup p25_ambt
 */
#if !defined(__P25_LC_TSBK__MBT_OSP_UU_VCH_GRANT_H__)
#define  __P25_LC_TSBK__MBT_OSP_UU_VCH_GRANT_H__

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
             * @brief Implements UU VCH GRANT - Unit-to-Unit Voice Channel Grant (OSP).
             * @ingroup p25_ambt
             */
            class DVM_COMMON_API MBT_OSP_UU_VCH_GRANT : public AMBT {
            public:
                /**
                 * @brief Initializes a new instance of the MBT_OSP_UU_VCH_GRANT class.
                 */
                MBT_OSP_UU_VCH_GRANT();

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
                 *  The header Source Address remains the source SU's address at this site: its WUID, or 0 ("No unit")
                 *  when it has none here. Without this call the grant names this site's system and the Source Address.
                 * @param netId Source SU's home WACN ID.
                 * @param sysId Source SU's home System ID.
                 * @param unitId Source SU's home Unit ID (Source ID).
                 */
                void setSrcIdentity(uint32_t netId, uint32_t sysId, uint32_t unitId);
                /**
                 * @brief Names the target SU by a full identity other than this site's system and Target Address.
                 *  The Target Address remains the target SU's address at this site: its WUID, or 0 ("No unit") when
                 *  it has none here. Without this call the grant names this site's system and the Target Address.
                 * @param netId Target SU's home WACN ID.
                 * @param sysId Target SU's home System ID.
                 * @param unitId Target SU's home Unit ID (Target ID).
                 */
                void setDstIdentity(uint32_t netId, uint32_t sysId, uint32_t unitId);

            public:
                /**
                 * @brief Flag forcing the use of the group voice channel ID regardless of value.
                 */
                DECLARE_PROPERTY(bool, forceChannelId, ForceChannelId);

                /** @name Common Data */
                /**
                 * @brief Rx Voice channel ID.
                 */
                DECLARE_PROTECTED_PROPERTY(uint8_t, rxGrpVchId, RxGrpVchId);
                /**
                 * @brief Rx Voice channel number.
                 */
                DECLARE_PROTECTED_PROPERTY(uint32_t, rxGrpVchNo, RxGrpVchNo);
                /** @} */

            private:
                bool m_srcIdentity;                     //!< Flag indicating the source SU is named by m_srcNetId, m_srcSysId and m_srcUnitId.
                uint32_t m_srcNetId;                    //!< Source SU's home WACN ID.
                uint32_t m_srcSysId;                    //!< Source SU's home System ID.
                uint32_t m_srcUnitId;                   //!< Source SU's home Unit ID.
                bool m_dstIdentity;                     //!< Flag indicating the target SU is named by m_dstNetId, m_dstSysId and m_dstUnitId.
                uint32_t m_dstNetId;                    //!< Target SU's home WACN ID.
                uint32_t m_dstSysId;                    //!< Target SU's home System ID.
                uint32_t m_dstUnitId;                   //!< Target SU's home Unit ID.
            };
        } // namespace tsbk
    } // namespace lc
} // namespace p25

#endif // __P25_LC_TSBK__MBT_OSP_UU_VCH_GRANT_H__
