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
 * @file P25RoamingStateFile.h
 * @ingroup fne_network
 * @file P25RoamingStateFile.cpp
 * @ingroup fne_network
 */
#if !defined(__FNE_P25_ROAMING_STATE_FILE_H__)
#define __FNE_P25_ROAMING_STATE_FILE_H__

#include "fne/Defines.h"
#include "common/network/roaming/P25Roaming.h"

#include <cstdint>
#include <string>
#include <vector>

namespace network
{
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /**
     * @addtogroup fne_network
     * @{
     */

    /** @brief Version of the P25 roaming home state file format this build writes and reads; a file of another version
     *  is rejected whole. */
    const uint32_t ROAM_STATE_VERSION = 1U;
    /** @brief Most records of each kind (home location, radio inhibit) the home state file holds; a file with more is
     *  rejected whole, and a save writes at most this many of each, lowest Unit ID first. */
    const uint32_t ROAM_STATE_MAX_RECORDS = 65536U;
    /** @brief Largest home state file read, in bytes (8 MiB, above the size of a file holding ROAM_STATE_MAX_RECORDS of
     *  each kind); a larger file is rejected whole without being read. */
    const uint32_t ROAM_STATE_MAX_BYTES = 8388608U;
    /** @brief Longest line of the home state file, in bytes, end of line excluded; a longer line rejects the file. */
    const uint32_t ROAM_STATE_MAX_LINE = 128U;
    /** @brief Shortest time in milliseconds between two saves of a changed home state file (5 s); a clean shutdown
     *  saves at once. */
    const uint64_t ROAM_STATE_SAVE_INTERVAL_MS = 5000U;
    /** @brief Most records skipped by one load that are logged one by one; the rest are only counted in the load's
     *  summary line. */
    const uint32_t ROAM_STATE_LOG_SKIPPED = 8U;

    /** @} */

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Encodes, decodes, reads and writes the P25 roaming home state file (system.p25RoamingStateFile): the home
     *  location records of this system's units served by other RFSSs and the radio inhibit records of this system's
     *  units, kept across an FNE restart.
     *
     *  The file is line-oriented text, one record per line, LF line ends:
     *
     *      # comment (ignored, as are empty lines)
     *      DVMP25ROAMSTATE,<version>,<WACN ID hex>,<System ID hex>
     *      H,<Unit ID>,<serving WACN ID hex>,<serving System ID hex>,<serving RFSS ID hex>,<peer ID>,<link 0|1|2>,<expires ms>
     *      I,<Unit ID>,INHIBITED|UNINHIBIT_PENDING
     *      END,<H record count>,<I record count>
     *
     *  The link field is 0 for a downstream peer, 1 for an upstream master link and 2 for an ISSI gateway link, whose
     *  peer ID is the remote system key; a file without ISSI gateway links reads as before.
     *
     *  Unit IDs, peer IDs, counts and the expiry time (milliseconds since the Unix epoch, the FNE's wall clock) are
     *  decimal; identities are hexadecimal. Decoding checks the syntax and the field widths only; whether a record is
     *  admissible under the running configuration is decided by the P25RoamingService that restores it.
     * @ingroup fne_network
     */
    class HOST_SW_API P25RoamingStateFile {
    public:
        /**
         * @brief Home location record of one of this system's units served by another RFSS (an H line).
         * @ingroup fne_network
         */
        struct HomeEntry {
            uint32_t unitId = 0U;                       //!< Unit ID of the home unit (24-bit; its WACN ID and System ID are
                                                        //!<  the file's).
            roaming::RfssIdentity serving;              //!< Serving RFSS the unit is registered at.
            uint32_t peerId = 0U;                       //!< Peer ID of the link toward the serving RFSS.
            bool upstream = false;                      //!< Flag indicating the link is an upstream master link or an ISSI
                                                        //!<  gateway link.
            bool gateway = false;                       //!< Flag indicating the link is an ISSI gateway link; peerId then
                                                        //!<  holds the remote system key (upstream is set as well).
            uint64_t expiresAtMs = 0U;                  //!< Registration expiry, in milliseconds since the Unix epoch.
        };

        /**
         * @brief Radio inhibit record of one of this system's units (an I line).
         * @ingroup fne_network
         */
        struct InhibitEntry {
            uint32_t unitId = 0U;                       //!< Unit ID of the home unit (24-bit).
            bool uninhibitPending = false;              //!< Flag indicating a Radio Uninhibit is pending; otherwise the unit
                                                        //!<  is radio inhibited.
        };

        /**
         * @brief Whole contents of a home state file.
         * @ingroup fne_network
         */
        struct Contents {
            uint32_t netId = 0U;                        //!< WACN ID of the system that wrote the file.
            uint32_t sysId = 0U;                        //!< System ID of the system that wrote the file.
            std::vector<HomeEntry> home;                //!< Home location records, in file order.
            std::vector<InhibitEntry> inhibit;          //!< Radio inhibit records, in file order.
        };

        /**
         * @brief Encodes the contents as file text, at most ROAM_STATE_MAX_RECORDS records of each kind (the first ones
         *  in the order given).
         * @param contents Contents to encode.
         * @returns std::string File text.
         */
        static std::string encode(const Contents& contents);
        /**
         * @brief Decodes file text. Any syntax error, field out of its width, unsupported version, missing or
         *  mismatched END line, line over ROAM_STATE_MAX_LINE or record count over ROAM_STATE_MAX_RECORDS rejects the
         *  whole text.
         * @param text File text.
         * @param[out] contents Decoded contents; written only on success.
         * @param[out] error Reason and line number when rejected.
         * @returns bool True if the text decoded; otherwise, false.
         */
        static bool decode(const std::string& text, Contents& contents, std::string& error);
        /**
         * @brief Reads a home state file of at most ROAM_STATE_MAX_BYTES.
         * @param path File path.
         * @param[out] text File text; written only on success.
         * @param[out] missing Flag indicating the file does not exist (not an error on a first start).
         * @param[out] error Reason when the file could not be read.
         * @returns bool True if the file was read; otherwise, false.
         */
        static bool read(const std::string& path, std::string& text, bool& missing, std::string& error);
        /**
         * @brief Writes a home state file atomically: the text goes to a temporary file in the same directory, created
         *  readable and writable by the owner only, which then replaces the file by rename. A reader therefore sees the
         *  previous file or the new one, never a partial one.
         * @param path File path.
         * @param text File text.
         * @param[out] error Reason when the file could not be written.
         * @returns bool True if the file was replaced; otherwise, false (the previous file is left as it was).
         */
        static bool write(const std::string& path, const std::string& text, std::string& error);

    private:
        /**
         * @brief Parses a decimal field: digits only, at most 20, value at most max.
         * @param text Field text.
         * @param max Largest accepted value.
         * @param[out] value Parsed value; written only on success.
         * @returns bool True if the field is a clean decimal value of at most max; otherwise, false.
         */
        static bool parseDec(const std::string& text, uint64_t max, uint64_t& value);
        /**
         * @brief Parses a hexadecimal field: hex digits only, 1 to digits of them.
         * @param text Field text.
         * @param digits Most hex digits accepted (the field width in nibbles).
         * @param[out] value Parsed value; written only on success.
         * @returns bool True if the field is a clean hexadecimal value of at most digits digits; otherwise, false.
         */
        static bool parseHex(const std::string& text, uint32_t digits, uint32_t& value);
        /**
         * @brief Splits a line at commas.
         * @param line Line text.
         * @returns std::vector<std::string> Fields (one empty field for an empty line).
         */
        static std::vector<std::string> split(const std::string& line);
    };
} // namespace network

#endif // __FNE_P25_ROAMING_STATE_FILE_H__
