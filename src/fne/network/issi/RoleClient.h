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
 * @file RoleClient.h
 * @ingroup fne_issi
 * @file RoleClient.cpp
 * @ingroup fne_issi
 */
#if !defined(__FNE_ISSI_ROLE_CLIENT_H__)
#define __FNE_ISSI_ROLE_CLIENT_H__

#include "fne/Defines.h"
#include "common/network/roaming/P25Roaming.h"

#include <cstdint>
#include <mutex>

namespace network
{
    namespace issi
    {
        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief A ROAM_ISGW_STATUS an ISSI gateway is to send to its home FNE.
         * @ingroup fne_issi
         */
        struct RoleStatusNotice {
            uint8_t version = 0U;                       //!< ROAMING protocol version negotiated on the home link.
            bool ready = false;                         //!< Flag indicating the gateway is ready to serve.
            uint8_t role = roaming::RoamIsgwRole::STANDBY; //!< Role held (RoamIsgwRole::E).
            uint32_t epoch = 0U;                        //!< Epoch of the role held; 0 before one was given on this login.
        };

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Holds an ISSI gateway's role in its system's gateway set, as the home FNE gives it in ROAM_ISGW_ROLE.
         *  The gateway holds the active role only while its home link is up and admitted and it is ready; it demotes
         *  itself at once when the link is lost, since the home can only elect another gateway after the link times out
         *  there. It answers every ROAM_ISGW_ROLE, and reports at login and on every change, with ROAM_ISGW_STATUS.
         *  It is a state machine that sends nothing itself: each call returns the status the owner is to send.
         * @ingroup fne_issi
         */
        class HOST_SW_API RoleClient {
        public:
            /**
             * @brief Initializes a role client with no home link, not ready and standby.
             */
            RoleClient();

            /**
             * @brief Sets whether the gateway is ready to serve (its configuration is valid and its ISSI transport is
             *  bound). A gateway that is not ready never holds the active role.
             * @param ready Flag indicating the gateway is ready to serve.
             * @param[out] notice Status to send; written only when the result is true.
             * @returns bool True if the status changed and a home link is up to report it on; otherwise, false.
             */
            bool setReady(bool ready, RoleStatusNotice& notice);
            /**
             * @brief Follows the home link. A login the link has not reported before starts without a role: the home may
             *  have restarted and begun its epochs again, so no epoch of an earlier login is compared with a new one. A
             *  link that is down demotes a gateway holding the active role at once.
             * @param up Flag indicating the home link is running.
             * @param loginCount Count of logins the home link has completed (Network::getLoginCount()).
             * @param admitted Flag indicating the home admitted this FNE as an ISSI gateway at that login (the config
             *  ack's gateway bit).
             * @param version ROAMING protocol version negotiated on the home link.
             * @param[out] notice Status to send; written only when the result is true.
             * @returns bool True if a new login admitted the gateway and its status is to be reported; otherwise, false.
             */
            bool sync(bool up, uint32_t loginCount, bool admitted, uint8_t version, RoleStatusNotice& notice);
            /**
             * @brief Records a ROAM_ISGW_ROLE from the home. The active role is taken only when the gateway is ready;
             *  otherwise it is declined by holding standby at the epoch given. A role of an older epoch than the one
             *  held on this login crossed a newer one and changes nothing. Every role is answered.
             * @param role Role given (RoamIsgwRole::E).
             * @param epoch Election epoch of the role (non-zero).
             * @param[out] notice Status to send; written only when the result is true.
             * @returns bool True if the home link is up and admitted, and the status is to be sent; otherwise, false.
             */
            bool role(uint8_t role, uint32_t epoch, RoleStatusNotice& notice);

            /**
             * @brief Gets whether the gateway may send and answer ISSI traffic: it holds the active role on an
             *  admitted home link and is ready.
             * @returns bool True if the gateway serves; otherwise, false.
             */
            bool active() const;
            /**
             * @brief Fences ISSI traffic to an election epoch: the gateway serves and holds the active role at
             *  exactly this epoch.
             * @param epoch Election epoch.
             * @returns bool True if the gateway serves at the epoch; otherwise, false.
             */
            bool holds(uint32_t epoch) const;
            /**
             * @brief Gets the epoch and ROAMING protocol version with which the gateway sends ISSI traffic to its home,
             *  read together while it serves.
             * @param[out] epoch Epoch of the active role held; written only when the result is true.
             * @param[out] version ROAMING protocol version negotiated on the home link; written only when the result is
             *  true.
             * @returns bool True if the gateway serves; otherwise, false.
             */
            bool fence(uint32_t& epoch, uint8_t& version) const;
            /**
             * @brief Gets the epoch of the role held.
             * @returns uint32_t Epoch; 0 before one was given on this login.
             */
            uint32_t epoch() const;
            /**
             * @brief Gets whether the home link is up and admitted the gateway.
             * @returns bool True if the home link is up and admitted; otherwise, false.
             */
            bool linked() const;

        private:
            mutable std::mutex m_mutex;                 //!< Guards the state below; the home link's thread and the
                                                        //!<  FNE clock both call in.
            bool m_linked;                              //!< Flag indicating the home link is up and admitted.
            uint32_t m_loginCount;                      //!< Home link login count last followed; 0 while the link is
                                                        //!<  down (a completed login counts from 1).
            uint8_t m_version;                          //!< ROAMING protocol version negotiated on the home link.
            bool m_ready;                               //!< Flag indicating the gateway is ready to serve.
            uint8_t m_role;                             //!< Role held (RoamIsgwRole::E).
            uint32_t m_epoch;                           //!< Epoch of the role held; 0 before one was given on this
                                                        //!<  login.

            /**
             * @brief Fills a status notice from the current state; the caller holds m_mutex.
             * @param[out] notice Status to send.
             */
            void noticeLocked(RoleStatusNotice& notice) const;
            /**
             * @brief Checks whether an epoch is older than another in 32-bit serial order (the home skips 0 when it
             *  wraps).
             * @param epoch Epoch to check.
             * @param than Epoch to compare against.
             * @returns bool True if the epoch is older; otherwise, false.
             */
            static bool olderEpoch(uint32_t epoch, uint32_t than);
        };
    } // namespace issi
} // namespace network

#endif // __FNE_ISSI_ROLE_CLIENT_H__
