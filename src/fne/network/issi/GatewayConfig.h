// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
/**
 * @defgroup fne_issi ISSI Gateway
 * @brief Implementation for an FNE serving as one of its system's P25 ISSI gateways.
 * @ingroup fne_network
 *
 * @file GatewayConfig.h
 * @ingroup fne_issi
 * @file GatewayConfig.cpp
 * @ingroup fne_issi
 */
#if !defined(__FNE_ISSI_GATEWAY_CONFIG_H__)
#define __FNE_ISSI_GATEWAY_CONFIG_H__

#include "fne/Defines.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/yaml/Yaml.h"

#include <cstdint>
#include <vector>

namespace network
{
    // ---------------------------------------------------------------------------
    //  Class Prototypes
    // ---------------------------------------------------------------------------

    class HOST_SW_API P25RoamingConfig;

    namespace issi
    {
        // ---------------------------------------------------------------------------
        //  Constants
        // ---------------------------------------------------------------------------

        /**
         * @addtogroup fne_issi
         * @{
         */

        /** @brief Largest peer ID an FNE uses on its upstream master (as for every peers entry). */
        const uint32_t GATEWAY_HOME_PEER_ID_MAX = 999999999U;

        /** @} */

        /**
         * @brief Result of loading the ISSI gateway configuration (the issi section).
         * @ingroup fne_issi
         */
        namespace GatewayConfigLoad {
            /** @brief ISSI Gateway Configuration Load Result */
            enum E : uint8_t {
                OK = 0U,                                //!< Loaded (the gateway is enabled, or the section is absent or
                                                        //!<  disabled)
                ROAMING_REQUIRED = 1U,                  //!< Enabled while this FNE's P25 roaming is not; the gateway
                                                        //!<  offers this FNE's system identity, which must be its home
                                                        //!<  FNE's; startup must fail
                INVALID_HOME_PEER = 2U,                 //!< Enabled with homePeerId absent, 0 or above
                                                        //!<  GATEWAY_HOME_PEER_ID_MAX; startup must fail
                INVALID_SYSTEMS = 3U                    //!< Enabled with systems absent, empty or malformed, or an entry
                                                        //!<  that is invalid (see validSystems()); startup must fail
            };
        }

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Holds the configuration of an FNE serving as one of its system's ISSI gateways: the upstream peers
         *  entry that connects it to its system's home FNE, and the remote ISSI systems it serves. The gateway offers
         *  its system identity and these systems at login to the home FNE, which admits it to the gateway set.
         * @ingroup fne_issi
         */
        class HOST_SW_API GatewayConfig {
        public:
            /**
             * @brief Initializes a disabled ISSI gateway configuration.
             */
            GatewayConfig();

            /**
             * @brief Loads the issi section. On any result other than OK the configuration is left disabled.
             * @param issiConf issi section node (absent, or enable false, leaves the gateway disabled).
             * @param roamingConfig This FNE's loaded P25 roaming configuration, whose system identity the gateway offers.
             * @returns GatewayConfigLoad::E Load result.
             */
            GatewayConfigLoad::E load(yaml::Node& issiConf, const P25RoamingConfig& roamingConfig);
            /**
             * @brief Sets the configuration directly (used by tests and harnesses); applies the same validation as
             *  load() for an enabled gateway.
             * @param homePeerId Peer ID of the peers entry that connects this FNE to its home FNE.
             * @param systems Remote ISSI systems served (RFSS ID unused).
             * @param roamingConfig This FNE's P25 roaming configuration.
             * @returns GatewayConfigLoad::E Validation result; the configuration is enabled only on OK.
             */
            GatewayConfigLoad::E set(uint32_t homePeerId, const std::vector<roaming::RfssIdentity>& systems,
                const P25RoamingConfig& roamingConfig);

            /**
             * @brief Gets whether this FNE serves as an ISSI gateway (issi.enable).
             * @returns bool True if the gateway is enabled and its configuration is valid; otherwise, false.
             */
            bool enabled() const { return m_enabled; }
            /**
             * @brief Gets the peer ID of the peers entry that connects this gateway to its system's home FNE
             *  (issi.homePeerId).
             * @returns uint32_t Home link peer ID, or 0 while the gateway is disabled.
             */
            uint32_t homePeerId() const { return m_homePeerId; }
            /**
             * @brief Gets the remote ISSI systems this gateway serves (issi.systems), offered at login.
             * @returns const std::vector<roaming::RfssIdentity>& Remote systems (RFSS ID 0); empty while the gateway is
             *  disabled.
             */
            const std::vector<roaming::RfssIdentity>& systems() const { return m_systems; }
            /**
             * @brief Checks whether this gateway serves a remote ISSI system.
             * @param netId Remote system WACN ID.
             * @param sysId Remote system System ID.
             * @returns bool True if the system is listed in issi.systems; otherwise, false (always while disabled).
             */
            bool serves(uint32_t netId, uint32_t sysId) const;

            /**
             * @brief Validates the remote ISSI systems of a gateway: 1 - roaming::ROAM_ISGW_MAX_SYSTEMS entries, each
             *  assigned (WACN ID 1 - FFFFF, System ID 1 - FFF), outside BEE00 - BEEFF, not this system, and listed once.
             * @param systems Remote systems.
             * @param netId This system's WACN ID.
             * @param sysId This system's System ID.
             * @returns bool True if every entry is valid; otherwise, false.
             */
            static bool validSystems(const std::vector<roaming::RfssIdentity>& systems, uint32_t netId, uint32_t sysId);

        private:
            bool m_enabled;                             //!< Flag indicating this FNE serves as an ISSI gateway.
            uint32_t m_homePeerId;                      //!< Peer ID of the peers entry connecting to the home FNE.
            std::vector<roaming::RfssIdentity> m_systems; //!< Remote ISSI systems served.

            /**
             * @brief Parses issi.systems: a sequence of entries, each with netId and sysId (hexadecimal strings).
             * @param node systems node.
             * @param[out] systems Parsed entries; written only on success.
             * @returns bool True if the node is a sequence of well formed entries; otherwise, false.
             */
            static bool parseSystems(yaml::Node& node, std::vector<roaming::RfssIdentity>& systems);
            /**
             * @brief Clears the configuration to a disabled gateway.
             */
            void reset();
        };
    } // namespace issi
} // namespace network

#endif // __FNE_ISSI_GATEWAY_CONFIG_H__
