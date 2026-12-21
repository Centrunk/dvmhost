// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/lookups/PeerListLookup.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>

namespace {
    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Owns a temporary peer list file for lookup tests.
     * @ingroup lookups_peer
     */
    class PeerListTestFile {
    public:
        /** @brief Creates a uniquely named temporary file path. */
        PeerListTestFile() : path("/tmp/dvm-peer-list-test-" +
            std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".dat")
        {
            /* stub */
        }

        /** @brief Removes the test file, including after an assertion fails. */
        ~PeerListTestFile()
        {
            std::remove(path.c_str());
        }

        /**
         * @brief Replaces the file contents for an initial load.
         * @param contents Peer list file contents.
         */
        void write(const std::string& contents)
        {
            std::ofstream file(path);
            REQUIRE(file.is_open());
            file << contents;
            file.close();
            REQUIRE_FALSE(file.fail());
        }

        /**
         * @brief Reads the file contents.
         * @returns std::string File contents.
         */
        std::string read() const
        {
            std::ifstream file(path);
            return std::string((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
        }

        std::string path; //!< Temporary peer list file path.
    };
}

TEST_CASE("Peer list ISSI gateway columns", "[lookups][peer-list][isgw]")
{
    SECTION("Rows_Without_The_Columns_Are_Not_Gateways") {
        PeerListTestFile file;
        file.write("1001,pw,0,Site,0,0,0,0,4,40000,0,1\n1002,pw,0,Old Site,0,0,0,0,4,40000,\n");
        lookups::PeerListLookup lookup(file.path, 0U, true, false);
        REQUIRE(lookup.read());

        for (uint32_t id : { 1001U, 1002U }) {
            INFO("peer " << id);
            lookups::PeerId peer = lookup.find(id);
            CHECK_FALSE(peer.peerDefault());
            CHECK_FALSE(peer.issiGateway());
            CHECK(peer.issiGatewayPriority() == 0U);
        }
    }

    SECTION("Gateway_Priority_Bounds") {
        PeerListTestFile file;
        file.write(
            "2001,pw,0,GW 1,0,0,0,0,4,40000,0,1,1,1\n"
            "2004,pw,0,GW 4,0,0,0,0,4,40000,0,1,1,4\n"
            "2010,pw,0,Zero,0,0,0,0,4,40000,0,1,1,0\n"
            "2011,pw,0,Five,0,0,0,0,4,40000,0,1,1,5\n"
            "2012,pw,0,Missing,0,0,0,0,4,40000,0,1,1\n"
            "2013,pw,0,Empty,0,0,0,0,4,40000,0,1,1,\n"
            "2014,pw,0,Text,0,0,0,0,4,40000,0,1,1,x\n"
            "2015,pw,0,Negative,0,0,0,0,4,40000,0,1,1,-1\n"
            "2020,pw,0,Not GW,0,0,0,0,4,40000,0,1,0,3\n");
        lookups::PeerListLookup lookup(file.path, 0U, true, false);
        REQUIRE(lookup.read());

        CHECK(lookup.find(2001U).issiGateway());
        CHECK(lookup.find(2001U).issiGatewayPriority() == lookups::PEER_ISSI_GATEWAY_PRIORITY_MIN);
        CHECK(lookup.find(2004U).issiGateway());
        CHECK(lookup.find(2004U).issiGatewayPriority() == lookups::PEER_ISSI_GATEWAY_PRIORITY_MAX);

        // a gateway without a priority of 1 - 4 is still a peer, but not a gateway
        for (uint32_t id : { 2010U, 2011U, 2012U, 2013U, 2014U, 2015U, 2020U }) {
            INFO("peer " << id);
            lookups::PeerId peer = lookup.find(id);
            CHECK_FALSE(peer.peerDefault());
            CHECK(peer.allowUnitToUnit());
            CHECK_FALSE(peer.issiGateway());
            CHECK(peer.issiGatewayPriority() == 0U);
        }
    }

    SECTION("Saved_Rows") {
        PeerListTestFile file;
        file.write("3001,pw,0,GW,0,0,0,0,4,40000,0,1,1,2\n");
        {
            lookups::PeerListLookup lookup(file.path, 0U, true, false);
            REQUIRE(lookup.read());
            lookup.commit(true);
        }

        CHECK(file.read() == "3001,pw,0,GW,0,0,0,0,4,40000,0,1,1,2\n");

        file.write("3002,pw,0,Site,0,0,0,0,4,40000,0,0\n");
        {
            lookups::PeerListLookup lookup(file.path, 0U, true, false);
            REQUIRE(lookup.read());
            lookup.commit(true);
        }

        CHECK(file.read() == "3002,pw,0,Site,0,0,0,0,4,40000,0,0,0,0\n");
    }

    SECTION("Copy_Keeps_Gateway_Fields") {
        lookups::PeerId source(4001U, "GW", "pw", false);
        source.issiGateway(true);
        source.issiGatewayPriority(3U);

        lookups::PeerId copy;
        copy = source;
        CHECK(copy.issiGateway());
        CHECK(copy.issiGatewayPriority() == 3U);
    }
}
