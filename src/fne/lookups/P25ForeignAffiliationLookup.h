// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @file P25ForeignAffiliationLookup.h
 * @ingroup fne_lookups
 * @file P25ForeignAffiliationLookup.cpp
 * @ingroup fne_lookups
 */
#if !defined(__FNE_P25_FOREIGN_AFFILIATION_LOOKUP_H__)
#define __FNE_P25_FOREIGN_AFFILIATION_LOOKUP_H__

#include "fne/Defines.h"
#include "common/network/RawFrameQueue.h"
#include "common/network/roaming/P25Roaming.h"

#include <cstdint>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace fne_lookups
{
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /**
     * @brief Most foreign SUs one peer may hold. A peer's complete state is the bulk UNIT_REGS_SUID snapshot it sends
     *  after a reconnect, which carries at most (DATA_PACKET_LENGTH - 4) / 8 = 2047 entries; an SU past that could never
     *  be restored, so a single announcement of a new SU beyond it is refused.
     * @ingroup fne_lookups
     */
    const uint32_t FOREIGN_MAX_SUIDS_PER_PEER = (network::DATA_PACKET_LENGTH - network::roaming::MSG_ANNC_SUID_BULK_HDR_LEN) /
        network::roaming::MSG_ANNC_UNIT_REG_SUID_LEN;

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Stores foreign (roaming) SU registrations and group affiliations by packed SUID and owning peer.
     *  Own-system units stay in the per-peer affiliation lookups keyed by bare Unit ID.
     * @ingroup fne_lookups
     */
    class HOST_SW_API P25ForeignAffiliationLookup {
    public:
        /**
         * @brief One foreign SU known behind a peer.
         * @ingroup fne_lookups
         */
        struct Entry {
            network::roaming::SUID suid;                //!< Foreign SUID.
            uint32_t peerId = 0U;                       //!< Peer that announced the SU.
            uint32_t talkgroup = 0U;                    //!< Affiliated local talkgroup (0 = none).
            bool registered = false;                    //!< True while the SU is registered behind the peer.
        };

        /**
         * @brief Initializes a new instance of the P25ForeignAffiliationLookup class.
         */
        P25ForeignAffiliationLookup();
        /**
         * @brief Copy construction is disabled; the instance owns a mutex and the state it guards.
         * @param other Instance that would be copied.
         */
        P25ForeignAffiliationLookup(const P25ForeignAffiliationLookup& other) = delete;
        /**
         * @brief Copy assignment is disabled; the instance owns a mutex and the state it guards.
         * @param other Instance that would be copied.
         * @returns P25ForeignAffiliationLookup& Not applicable; the operator is deleted.
         */
        P25ForeignAffiliationLookup& operator=(const P25ForeignAffiliationLookup& other) = delete;

        /**
         * @brief Registers a foreign SU behind a peer (moving it from any other peer).
         * @param suid Foreign SUID.
         * @param peerId Announcing peer ID.
         * @returns bool True if stored; false for peer 0 or an out-of-range SUID.
         */
        bool registerUnit(const network::roaming::SUID& suid, uint32_t peerId);
        /**
         * @brief Removes a foreign SU when it is registered behind the specified peer.
         * @param suid Foreign SUID.
         * @param peerId Announcing peer ID.
         * @returns bool True if removed; otherwise, false.
         */
        bool deregisterUnit(const network::roaming::SUID& suid, uint32_t peerId);
        /**
         * @brief Records a foreign SU's group affiliation behind a peer (moving it from any other peer, which ends
         *  its registration there).
         * @param suid Foreign SUID.
         * @param peerId Announcing peer ID.
         * @param talkgroup Local talkgroup ID.
         * @param[out] previousPeerId Peer the SU was moved from (0 when it was not behind another peer).
         * @returns bool True if stored; false for peer 0 or an out-of-range SUID.
         */
        bool affiliate(const network::roaming::SUID& suid, uint32_t peerId, uint32_t talkgroup, uint32_t& previousPeerId);
        /**
         * @brief Replaces a peer's foreign registrations with a complete snapshot.
         * @param peerId Announcing peer ID.
         * @param regs Complete list of foreign SUIDs registered behind the peer.
         * @returns std::vector<network::roaming::SUID> SUIDs whose registration the snapshot removed.
         */
        std::vector<network::roaming::SUID> replacePeerRegistrations(uint32_t peerId, const std::vector<network::roaming::SUID>& regs);
        /**
         * @brief Replaces a peer's foreign affiliations with a complete snapshot (moving each listed SU from any other
         *  peer, which ends its registration there).
         * @param peerId Announcing peer ID.
         * @param affs Complete list of foreign SUIDs and talkgroups behind the peer.
         * @returns std::vector<Entry> Entries the snapshot moved from another peer, as they were before the move.
         */
        std::vector<Entry> replacePeerAffiliations(uint32_t peerId, const std::vector<network::roaming::SuidAnnouncement>& affs);
        /**
         * @brief Removes every foreign SU behind a peer.
         * @param peerId Peer ID.
         * @returns std::vector<network::roaming::SUID> Removed SUIDs.
         */
        std::vector<network::roaming::SUID> erasePeer(uint32_t peerId);
        /**
         * @brief Finds a foreign SU.
         * @param suid Foreign SUID.
         * @param[out] entry Entry when found.
         * @returns bool True if found; otherwise, false.
         */
        bool find(const network::roaming::SUID& suid, Entry& entry) const;
        /**
         * @brief Gets a copy of every entry.
         * @returns std::vector<Entry> Entries.
         */
        std::vector<Entry> snapshot() const;
        /**
         * @brief Gets the number of foreign SUs held behind a peer.
         * @param peerId Peer ID.
         * @returns size_t Entries owned by the peer.
         */
        size_t peerCount(uint32_t peerId) const;

    private:
        mutable std::mutex m_mutex;
        std::unordered_map<uint64_t, Entry> m_entries;
    };
} // namespace fne_lookups

#endif // __FNE_P25_FOREIGN_AFFILIATION_LOOKUP_H__
