// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */

#include <catch2/catch_test_macros.hpp>

#include "fne/P25RoamingFabric.h"
#include "fne/network/P25RoamingStateFile.h"
#include "common/network/RTPFNEHeader.h"

#include <cstdio>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>

#include <dirent.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace network;
using namespace network::roaming;
using namespace p25;
using namespace roamfabric;

namespace {
    const P25RoamingLink A_TO_B = { 2001U, false };
    const P25RoamingLink B_TO_A = { 2001U, true };
    const P25RoamingLink B_TO_C = { 2002U, false };
    const P25RoamingLink C_TO_B = { 2002U, true };
    const P25RoamingLink A_HOST = { 1001U, false };
    const P25RoamingLink C_HOST = { 3001U, false };

    const SUID ROAMER = { 0xDEE00U, 0x911U, 1000000U };
    const SUID ROAMER2 = { 0xDEE00U, 0x911U, 1000003U };
    const uint32_t INHIBITED_UNIT = 1000001U;
    const uint32_t PENDING_UNIT = 1000002U;
    const RfssIdentity HOST_A_RFSS = { 0xDEE00U, 0x13BU, 0x01U };
    const RfssIdentity HOST_C_RFSS = { 0xDEE00U, 0x222U, 0x01U };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Temporary directory created for one test and removed, with everything in it, when the test ends.
     * @ingroup fne_network
     */
    class TempDir {
    public:
        /**
         * @brief Creates the directory.
         */
        TempDir() : path()
        {
            char name[] = "/tmp/dvm-roam-state-XXXXXX";
            char* made = ::mkdtemp(name);
            REQUIRE(made != nullptr);
            path = made;
        }
        /**
         * @brief Removes the directory and its entries.
         */
        ~TempDir()
        {
            for (const std::string& name : entries()) {
                ::unlink(file(name).c_str());
            }

            ::rmdir(path.c_str());
        }
        TempDir(const TempDir&) = delete;
        TempDir& operator=(const TempDir&) = delete;

        /**
         * @brief Gets the path of a file in the directory.
         * @param name File name.
         * @returns std::string Path.
         */
        std::string file(const std::string& name) const { return path + "/" + name; }
        /**
         * @brief Lists the entries of the directory.
         * @returns std::vector<std::string> Entry names.
         */
        std::vector<std::string> entries() const
        {
            std::vector<std::string> names;
            DIR* dir = ::opendir(path.c_str());
            if (dir == nullptr) {
                return names;
            }

            while (struct dirent* e = ::readdir(dir)) {
                const std::string name = e->d_name;
                if (name != "." && name != "..") {
                    names.push_back(name);
                }
            }

            ::closedir(dir);
            return names;
        }

        std::string path;                               //!< Directory path.
    };

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Writes a text file.
     * @param path File path.
     * @param text File text.
     */
    void writeText(const std::string& path, const std::string& text)
    {
        std::ofstream file(path, std::ios::binary | std::ios::trunc);
        REQUIRE(file.is_open());
        file << text;
    }

    /**
     * @brief Reads a text file.
     * @param path File path.
     * @returns std::string File text (empty when absent).
     */
    std::string readText(const std::string& path)
    {
        std::ifstream file(path, std::ios::binary);
        std::stringstream text;
        text << file.rdbuf();
        return text.str();
    }

    /**
     * @brief Formats a millisecond time as a decimal field.
     * @param value Time in milliseconds.
     * @returns std::string Decimal text.
     */
    std::string ms(uint64_t value) { return std::to_string((unsigned long long)value); }

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Serving FNE A ($13B, host A), home FNE B ($911) that can be restarted with a home state file, and serving
     *  FNE C ($222, host C).
     * @ingroup fne_network
     */
    struct Persisted {
        TempDir dir;                                    //!< Directory holding the home state file.
        std::string path;                               //!< Home state file path (empty without persistence).
        Fabric fabric;                                  //!< Fabric.
        FabricFne a;                                    //!< Serving FNE $13B.
        std::unique_ptr<FabricFne> b;                   //!< Home FNE $911.
        FabricFne c;                                    //!< Serving FNE $222.
        FabricHost hostA;                               //!< Site behind A.
        FabricHost hostC;                               //!< Site behind C.

        /**
         * @brief Initializes the topology with every link up.
         * @param persist Flag indicating the home keeps a home state file.
         */
        explicit Persisted(bool persist = true) :
            dir(),
            path(),
            fabric(),
            a(fabric, 0xDEE00U, 0x13BU),
            b(),
            c(fabric, 0xDEE00U, 0x222U),
            hostA(HOST_A_RFSS),
            hostC(HOST_C_RFSS)
        {
            path = persist ? dir.file("p25-roaming-state.dat") : std::string();
            a.mobility.linkUp(A_HOST, true, false, 0xDEE00U, 0x13BU);
            c.mobility.linkUp(C_HOST, true, false, 0xDEE00U, 0x222U);
            wireHost(fabric, a, A_HOST, hostA, "A", "hA");
            wireHost(fabric, c, C_HOST, hostC, "C", "hC");
            b.reset(newHome());
            reconnectA();
            reconnectC();

            fabric.addClock([this](uint64_t now, uint32_t step) {
                a.clock(now);
                b->clock(now);
                c.clock(now);
                hostA.client.clock(step);
                hostC.client.clock(step);
            });
        }

        /**
         * @brief Creates a home FNE with empty tables and the state file set, its links not up.
         * @returns FabricFne* New home FNE.
         */
        FabricFne* newHome()
        {
            FabricFne* home = new FabricFne(fabric, 0xDEE00U, 0x911U);
            home->authorized.insert(ROAMER.unitId);
            home->authorized.insert(ROAMER2.unitId);
            home->mobility.setStateFile(path);
            return home;
        }

        /**
         * @brief Restarts the home FNE: it saves as at a clean shutdown, the serving FNEs see their links drop, and the
         *  home comes back and loads its state file with none of its links up.
         * @returns bool Result of the load.
         */
        bool restartHome()
        {
            b->mobility.saveState(fabric.now, true);
            a.mobility.linkDown(A_TO_B);
            a.sd.linkDown(A_TO_B);
            a.links.erase(A_TO_B.key());
            c.mobility.linkDown(C_TO_B);
            c.sd.linkDown(C_TO_B);
            c.links.erase(C_TO_B.key());
            b.reset(newHome());
            return b->mobility.loadState(fabric.now);
        }

        /**
         * @brief Raises the link between A and the home on both sides (A then registers its roamers again).
         */
        void reconnectA()
        {
            b->mobility.linkUp(B_TO_A, true, true, 0xDEE00U, 0x13BU);
            wire(fabric, a, A_TO_B, *b, B_TO_A, "A", "B");
            a.mobility.linkUp(A_TO_B, true, true, 0xDEE00U, 0x911U);
        }

        /**
         * @brief Raises the link between the home and C on both sides.
         */
        void reconnectC()
        {
            b->mobility.linkUp(B_TO_C, true, true, 0xDEE00U, 0x222U);
            wire(fabric, *b, B_TO_C, c, C_TO_B, "B", "C");
            c.mobility.linkUp(C_TO_B, true, true, 0xDEE00U, 0x911U);
        }
    };

    /**
     * @brief Home FNE B ($911) alone, with a home state file in a temporary directory and no link up.
     * @ingroup fne_network
     */
    struct LoneHome {
        TempDir dir;                                    //!< Directory holding the home state file.
        std::string path;                               //!< Home state file path.
        Fabric fabric;                                  //!< Fabric (clock source).
        FabricFne home;                                 //!< Home FNE $911.

        /**
         * @brief Initializes the home with units 1000000 - 1000006 authorized.
         */
        LoneHome() : dir(), path(), fabric(), home(fabric, 0xDEE00U, 0x911U)
        {
            path = dir.file("p25-roaming-state.dat");
            for (uint32_t unit = 1000000U; unit <= 1000006U; unit++) {
                home.authorized.insert(unit);
            }

            home.mobility.setStateFile(path);
        }
    };

    /** @brief Load time of the hand-built files. */
    const uint64_t LOAD_MS = 1000000U;

    /**
     * @brief Builds a valid hand-written home state file: unit 1000000 served by $DEE00.$13B RFSS $01 behind upstream
     *  link 2001 until expiry, unit 1000001 radio inhibited and unit 1000002 with an uninhibit pending.
     * @param expiry Expiry of the home location record in milliseconds.
     * @returns std::string File text.
     */
    std::string validFile(uint64_t expiry)
    {
        return "DVMP25ROAMSTATE,1,DEE00,911\n"
            "H,1000000,DEE00,13B,01,2001,1," + ms(expiry) + "\n"
            "I,1000001,INHIBITED\n"
            "I,1000002,UNINHIBIT_PENDING\n"
            "END,1,2\n";
    }
} // namespace

TEST_CASE("Home state file: known-answer encoding built by hand", "[p25][fne][roaming][persist]")
{
    P25RoamingStateFile::Contents contents;
    contents.netId = 0xDEE00U;
    contents.sysId = 0x911U;
    P25RoamingStateFile::HomeEntry home;
    home.unitId = 1000000U;
    home.serving = HOST_A_RFSS;
    home.peerId = 2001U;
    home.upstream = true;
    home.expiresAtMs = 1765000123456ULL;
    contents.home.push_back(home);
    P25RoamingStateFile::InhibitEntry inhibit;
    inhibit.unitId = 1000001U;
    contents.inhibit.push_back(inhibit);
    inhibit.unitId = 1000002U;
    inhibit.uninhibitPending = true;
    contents.inhibit.push_back(inhibit);

    CHECK(P25RoamingStateFile::encode(contents) ==
        "# DVM FNE P25 roaming home state, written by the FNE; do not edit\n"
        "DVMP25ROAMSTATE,1,DEE00,911\n"
        "H,1000000,DEE00,13B,01,2001,1,1765000123456\n"
        "I,1000001,INHIBITED\n"
        "I,1000002,UNINHIBIT_PENDING\n"
        "END,1,2\n");

    // an empty home writes its header and END line only
    P25RoamingStateFile::Contents empty;
    empty.netId = 0x00001U;
    empty.sysId = 0x001U;
    CHECK(P25RoamingStateFile::encode(empty) ==
        "# DVM FNE P25 roaming home state, written by the FNE; do not edit\n"
        "DVMP25ROAMSTATE,1,00001,001\n"
        "END,0,0\n");
}

TEST_CASE("Home state file: a hand-built file is decoded field by field", "[p25][fne][roaming][persist]")
{
    P25RoamingStateFile::Contents contents;
    std::string error;
    REQUIRE(P25RoamingStateFile::decode("# comment\n\n" + validFile(1765000123456ULL), contents, error));
    CHECK(contents.netId == 0xDEE00U);
    CHECK(contents.sysId == 0x911U);
    REQUIRE(contents.home.size() == 1U);
    CHECK(contents.home[0U].unitId == 1000000U);
    CHECK(contents.home[0U].serving == HOST_A_RFSS);
    CHECK(contents.home[0U].peerId == 2001U);
    CHECK(contents.home[0U].upstream);
    CHECK(contents.home[0U].expiresAtMs == 1765000123456ULL);
    REQUIRE(contents.inhibit.size() == 2U);
    CHECK(contents.inhibit[0U].unitId == 1000001U);
    CHECK_FALSE(contents.inhibit[0U].uninhibitPending);
    CHECK(contents.inhibit[1U].unitId == 1000002U);
    CHECK(contents.inhibit[1U].uninhibitPending);

    // field width boundaries: the largest Unit ID, peer ID and expiry decode, one past them does not
    const std::string top = "DVMP25ROAMSTATE,1,FFFFF,FFF\nH,16777215,FFFFF,FFF,FF,4294967295,0,18446744073709551615\nEND,1,0\n";
    REQUIRE(P25RoamingStateFile::decode(top, contents, error));
    CHECK(contents.home[0U].unitId == ROAM_MAX_UNIT_ID);
    CHECK(contents.home[0U].peerId == 0xFFFFFFFFU);
    CHECK(contents.home[0U].expiresAtMs == UINT64_MAX);
    CHECK_FALSE(P25RoamingStateFile::decode("DVMP25ROAMSTATE,1,DEE00,911\nH,16777216,DEE00,13B,01,1,0,1\nEND,1,0\n", contents, error));
    CHECK_FALSE(P25RoamingStateFile::decode("DVMP25ROAMSTATE,1,DEE00,911\nH,1,DEE00,13B,01,4294967296,0,1\nEND,1,0\n", contents, error));
    CHECK_FALSE(P25RoamingStateFile::decode("DVMP25ROAMSTATE,1,DEE00,911\nH,1,DEE00,13B,01,1,0,18446744073709551616\nEND,1,0\n", contents, error));
}

TEST_CASE("Home state file: an ISSI gateway link is written as link 2 and read back", "[p25][fne][roaming][persist][isgw]")
{
    // the link names the remote system $A4C21.$2F1, key (0xA4C21 << 12) | 0x2F1 = 2764182257
    P25RoamingStateFile::Contents contents;
    contents.netId = 0xDEE00U;
    contents.sysId = 0x911U;
    P25RoamingStateFile::HomeEntry home;
    home.unitId = 1000000U;
    home.serving = RfssIdentity{ 0xA4C21U, 0x2F1U, 0x01U };
    home.peerId = 2764182257U;
    home.upstream = true;
    home.gateway = true;
    home.expiresAtMs = 1765000123456ULL;
    contents.home.push_back(home);

    const std::string text = "# DVM FNE P25 roaming home state, written by the FNE; do not edit\n"
        "DVMP25ROAMSTATE,1,DEE00,911\n"
        "H,1000000,A4C21,2F1,01,2764182257,2,1765000123456\n"
        "END,1,0\n";
    CHECK(P25RoamingStateFile::encode(contents) == text);

    P25RoamingStateFile::Contents decoded;
    std::string error;
    REQUIRE(P25RoamingStateFile::decode(text, decoded, error));
    REQUIRE(decoded.home.size() == 1U);
    CHECK(decoded.home[0U].peerId == 2764182257U);
    CHECK(decoded.home[0U].upstream);
    CHECK(decoded.home[0U].gateway);

    // the links of earlier files read as before
    REQUIRE(P25RoamingStateFile::decode(validFile(1765000123456ULL), decoded, error));
    CHECK(decoded.home[0U].upstream);
    CHECK_FALSE(decoded.home[0U].gateway);
}

TEST_CASE("Home state file: save then load restores home location and inhibit records, routed only once the link is up",
    "[p25][fne][roaming][persist]")
{
    Persisted t;
    REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(t.hostA.client.isRoamer(ROAMER));
    P25RoamingService::HomeRecord before;
    REQUIRE(t.b->mobility.homeRecord(ROAMER, before));
    t.b->mobility.recordRadioInhibit(INHIBITED_UNIT);
    t.b->mobility.recordRadioUninhibitPending(PENDING_UNIT);

    REQUIRE(t.restartHome());

    // the location is held, but nothing is routed toward a link that has not logged in since the restart
    const std::vector<P25RoamingService::HomeRecord> records = t.b->mobility.homeRecords();
    REQUIRE(records.size() == 1U);
    CHECK(records[0U].restored);
    CHECK(records[0U].suid == ROAMER);
    CHECK(records[0U].serving == HOST_A_RFSS);
    CHECK(records[0U].link == B_TO_A);
    CHECK(records[0U].expiresAtMs == before.expiresAtMs);
    P25RoamingService::HomeRecord rec;
    CHECK_FALSE(t.b->mobility.homeRecord(ROAMER, rec));
    CHECK_FALSE(t.b->mobility.homeUnitServedVia(ROAMER, B_TO_A));
    CHECK_FALSE(t.b->mobility.forcedQuery(ROAMER, t.fabric.now));
    CHECK(t.b->routes.empty());

    CHECK(t.b->mobility.isHomeUnitInhibited(INHIBITED_UNIT));
    CHECK_FALSE(t.b->mobility.isUninhibitPending(INHIBITED_UNIT));
    CHECK(t.b->mobility.isUninhibitPending(PENDING_UNIT));
    CHECK_FALSE(t.b->mobility.isHomeUnitInhibited(PENDING_UNIT));

    // the link logs in as the system the record names: the record is routed over it
    t.reconnectA();
    REQUIRE(t.b->mobility.homeRecord(ROAMER, rec));
    CHECK_FALSE(rec.restored);
    REQUIRE(t.b->routes.count(ROAMER.pack()) == 1U);
    CHECK(t.b->routes[ROAMER.pack()] == B_TO_A);
    CHECK(t.b->mobility.homeUnitServedVia(ROAMER, B_TO_A));

    // A's registration sent again on link up refreshes it, with nothing sent toward A's site
    const size_t outcomes = t.hostA.outcomes.size();
    t.fabric.advance(500U);
    REQUIRE(t.b->mobility.homeRecord(ROAMER, rec));
    CHECK(rec.expiresAtMs > before.expiresAtMs);
    CHECK(t.hostA.client.isRoamer(ROAMER));
    CHECK(t.hostA.outcomes.size() == outcomes);
    CHECK(t.fabric.count("B>A", NET_SUBFUNC::ROAM_HOME_DEREG) == 0U);
}

TEST_CASE("Home state file: a hand-built file is restored as written", "[p25][fne][roaming][persist]")
{
    LoneHome t;
    writeText(t.path, "# hand-built\n" + validFile(LOAD_MS + 60000U));
    REQUIRE(t.home.mobility.loadState(LOAD_MS));

    const std::vector<P25RoamingService::HomeRecord> records = t.home.mobility.homeRecords();
    REQUIRE(records.size() == 1U);
    CHECK(records[0U].suid == ROAMER);
    CHECK(records[0U].serving == HOST_A_RFSS);
    CHECK(records[0U].link == B_TO_A);
    CHECK(records[0U].expiresAtMs == LOAD_MS + 60000U);
    CHECK(records[0U].restored);
    CHECK(t.home.mobility.isHomeUnitInhibited(1000001U));
    CHECK(t.home.mobility.isUninhibitPending(1000002U));

    // nothing was skipped or shortened, so nothing is written back
    CHECK_FALSE(t.home.mobility.saveState(LOAD_MS + 10000U, true));
}

TEST_CASE("Home state file: truncated, corrupt, oversized and wrong-version files are rejected whole", "[p25][fne][roaming][persist]")
{
    const std::string good = validFile(LOAD_MS + 60000U);
    const std::string header = "DVMP25ROAMSTATE,1,DEE00,911\n";
    const std::string home = "H,1000000,DEE00,13B,01,2001,1," + ms(LOAD_MS + 60000U) + "\n";
    const std::vector<std::pair<std::string, std::string>> cases = {
        { "empty", "" },
        { "no final line end", good.substr(0U, good.size() - 1U) },
        { "no END line", header + home },
        { "cut inside a record", good.substr(0U, header.size() + 20U) },
        { "END counts", header + home + "END,1,1\n" },
        { "version 2", "DVMP25ROAMSTATE,2,DEE00,911\n" + home + "END,1,0\n" },
        { "version 0", "DVMP25ROAMSTATE,0,DEE00,911\n" + home + "END,1,0\n" },
        { "wrong magic", "DVMP25ROAM,1,DEE00,911\n" + home + "END,1,0\n" },
        { "no header", home + "END,1,0\n" },
        { "non-hex WACN", header + "H,1000000,DEE0G,13B,01,2001,1,1\nEND,1,0\n" },
        { "WACN too wide", header + "H,1000000,DEE000,13B,01,2001,1,1\nEND,1,0\n" },
        { "signed unit", header + "H,-1,DEE00,13B,01,2001,1,1\nEND,1,0\n" },
        { "link 3", header + "H,1000000,DEE00,13B,01,2001,3,1\nEND,1,0\n" },
        { "missing field", header + "H,1000000,DEE00,13B,01,2001,1\nEND,1,0\n" },
        { "extra field", header + "H,1000000,DEE00,13B,01,2001,1,1,9\nEND,1,0\n" },
        { "bad inhibit state", header + "I,1000001,BLOCKED\nEND,0,1\n" },
        { "unknown record", header + "X,1\nEND,0,0\n" },
        { "record after END", good + "I,1000003,INHIBITED\n" },
        { "line too long", "#" + std::string(ROAM_STATE_MAX_LINE, 'x') + "\n" + good },
        { "another system", "DVMP25ROAMSTATE,1,DEE00,222\n" + home + "END,1,0\n" },
        { "binary", std::string("\x00\x01\x02\n", 4U) }
    };

    for (const auto& c : cases) {
        INFO(c.first);
        LoneHome t;
        writeText(t.path, c.second);
        CHECK_FALSE(t.home.mobility.loadState(LOAD_MS));
        CHECK(t.home.mobility.homeRecords().empty());
        CHECK_FALSE(t.home.mobility.isHomeUnitInhibited(1000001U));
        CHECK_FALSE(t.home.mobility.isUninhibitPending(1000002U));

        // the rejected file is left as it was until the tables change
        CHECK_FALSE(t.home.mobility.saveState(LOAD_MS + 10000U, true));
        CHECK(readText(t.path) == c.second);
    }

    // a file over the size limit is rejected without being read
    LoneHome big;
    std::string text = good;
    const std::string filler = "#" + std::string(ROAM_STATE_MAX_LINE - 1U, 'x') + "\n";
    while (text.size() <= ROAM_STATE_MAX_BYTES) {
        text += filler;
    }
    writeText(big.path, text);
    CHECK_FALSE(big.home.mobility.loadState(LOAD_MS));
    CHECK(big.home.mobility.homeRecords().empty());

    // the same text one filler line under the limit is accepted
    LoneHome under;
    while (text.size() > ROAM_STATE_MAX_BYTES) {
        text.resize(text.size() - filler.size());
    }
    writeText(under.path, text);
    CHECK(under.home.mobility.loadState(LOAD_MS));
    CHECK(under.home.mobility.homeRecords().size() == 1U);

    // more records than the cap reject the file
    std::string many = header;
    for (uint32_t i = 0U; i <= ROAM_STATE_MAX_RECORDS; i++) {
        many += "I," + std::to_string(i + 1U) + ",INHIBITED\n";
    }
    many += "END,0," + std::to_string(ROAM_STATE_MAX_RECORDS + 1U) + "\n";
    P25RoamingStateFile::Contents contents;
    std::string error;
    CHECK_FALSE(P25RoamingStateFile::decode(many, contents, error));

    // a missing file is a first start, not an error
    LoneHome none;
    CHECK_FALSE(none.home.mobility.loadState(LOAD_MS));
    CHECK(none.dir.entries().empty());
}

TEST_CASE("Home state file: records the configuration does not admit are skipped, the rest restored", "[p25][fne][roaming][persist]")
{
    LoneHome t;
    t.home.authorized.erase(1000005U);
    for (uint32_t unit = 1000007U; unit <= 1000009U; unit++) {
        t.home.authorized.insert(unit);
    }

    const std::string future = ms(LOAD_MS + 60000U);
    writeText(t.path, "DVMP25ROAMSTATE,1,DEE00,911\n"
        "H,1000000,DEE00,13B,01,2001,1," + future + "\n"            // admitted
        "H,1000001,BEE00,13B,01,2001,1," + future + "\n"            // protected WACN
        "H,1000007,BEEFF,13B,01,2001,1," + future + "\n"            // protected WACN, last of the range
        "H,1000002,DEE00,13B,01,2001,1," + ms(LOAD_MS) + "\n"       // expired at the load
        "H,1000003,00000,13B,01,2001,1," + future + "\n"            // no serving identity
        "H,1000008,DEE00,000,01,2001,1," + future + "\n"            // no serving identity
        "H,1000004,DEE00,911,01,2001,1," + future + "\n"            // this system's RFSS behind an upstream link
        "H,1000009,DEE00,13B,01,0,1," + future + "\n"               // no link
        "H,1000005,DEE00,13B,01,2001,1," + future + "\n"            // not authorized by the RID ACL
        "H,0,DEE00,13B,01,2001,1," + future + "\n"                  // no unit ID
        "H,1000000,DEE00,222,01,2002,0," + future + "\n"            // duplicate
        "H,1000006,DEE00,13B,01,2001,1,18446744073709551615\n"      // admitted, expiry shortened
        "I,0,INHIBITED\n"                                           // no unit ID
        "I,1000001,INHIBITED\n"                                     // admitted
        "I,1000001,UNINHIBIT_PENDING\n"                             // duplicate
        "END,12,3\n");

    REQUIRE(t.home.mobility.loadState(LOAD_MS));
    const std::vector<P25RoamingService::HomeRecord> records = t.home.mobility.homeRecords();
    REQUIRE(records.size() == 2U);
    for (const P25RoamingService::HomeRecord& rec : records) {
        CHECK(rec.serving == HOST_A_RFSS);
        CHECK(rec.link == B_TO_A);
        if (rec.suid.unitId == 1000000U) {
            CHECK(rec.expiresAtMs == LOAD_MS + 60000U);
        }
        else {
            // never later than one registration lifetime from the load
            CHECK(rec.suid.unitId == 1000006U);
            CHECK(rec.expiresAtMs == LOAD_MS + (uint64_t)ROAM_DEFAULT_EXPIRES * 1000U);
        }
    }

    CHECK(t.home.mobility.isHomeUnitInhibited(1000001U));
    CHECK_FALSE(t.home.mobility.isUninhibitPending(1000001U));

    // the file is written again as the tables now stand
    REQUIRE(t.home.mobility.saveState(LOAD_MS + 1U, true));
    P25RoamingStateFile::Contents contents;
    std::string error;
    REQUIRE(P25RoamingStateFile::decode(readText(t.path), contents, error));
    CHECK(contents.home.size() == 2U);
    CHECK(contents.inhibit.size() == 1U);
}

TEST_CASE("Home state file: a restored record is replaced by a registration, and the serving RFSS it named must confirm",
    "[p25][fne][roaming][persist]")
{
    Persisted t;
    REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(t.hostA.client.isRoamer(ROAMER));
    REQUIRE(t.restartHome());

    // C's link comes back first and the roamer registers there, presence Confirmed: the registration replaces the
    //  restored record, and nothing goes toward A's link, which has not logged in since the restart
    t.reconnectC();
    REQUIRE(t.hostC.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    CHECK(t.hostC.client.isRoamer(ROAMER));
    P25RoamingService::HomeRecord rec;
    REQUIRE(t.b->mobility.homeRecord(ROAMER, rec));
    CHECK_FALSE(rec.restored);
    CHECK(rec.serving == HOST_C_RFSS);
    CHECK(rec.link == B_TO_C);
    CHECK(t.b->routes[ROAMER.pack()] == B_TO_C);
    CHECK(t.b->mobility.pendingCount() == 0U);

    // A returns and registers the roamer again, Not Confirmed: the home records it at C, so A must confirm presence
    //  (BACA 5.5.1(2b)(i)(2)) and releases it
    t.reconnectA();
    t.fabric.advance(1000U);
    CHECK_FALSE(t.hostA.client.isRoamer(ROAMER));
    CHECK(t.fabric.count("B>A", NET_SUBFUNC::ROAM_HOME_DEREG) == 0U);
    REQUIRE(t.b->mobility.homeRecord(ROAMER, rec));
    CHECK(rec.serving == HOST_C_RFSS);
    CHECK(t.b->routes[ROAMER.pack()] == B_TO_C);
}

TEST_CASE("Home state file: a restored record whose link stays down is never routed and expires", "[p25][fne][roaming][persist]")
{
    LoneHome t;
    writeText(t.path, validFile(LOAD_MS + 30000U));
    REQUIRE(t.home.mobility.loadState(LOAD_MS));

    t.home.mobility.clock(LOAD_MS + 29900U);
    REQUIRE(t.home.mobility.homeRecords().size() == 1U);
    P25RoamingService::HomeRecord rec;
    CHECK_FALSE(t.home.mobility.homeRecord(ROAMER, rec));
    CHECK(t.home.routeSets == 0U);

    t.home.mobility.clock(LOAD_MS + 30000U);
    CHECK(t.home.mobility.homeRecords().empty());
    CHECK(t.home.routeSets == 0U);

    // the expiry is saved by the clock that removed the record: the file no longer holds it
    CHECK_FALSE(t.home.mobility.saveState(LOAD_MS + 30001U, true));
    P25RoamingStateFile::Contents contents;
    std::string error;
    REQUIRE(P25RoamingStateFile::decode(readText(t.path), contents, error));
    CHECK(contents.home.empty());
    CHECK(contents.inhibit.size() == 2U);
}

TEST_CASE("Home state file: a restored record is dropped when its link logs in as something that may not carry it",
    "[p25][fne][roaming][persist]")
{
    const std::string future = ms(LOAD_MS + 60000U);
    {
        // the peer ID now belongs to another system
        LoneHome t;
        writeText(t.path, validFile(LOAD_MS + 60000U));
        REQUIRE(t.home.mobility.loadState(LOAD_MS));
        t.home.mobility.linkUp(B_TO_A, true, true, 0xDEE00U, 0x222U);
        CHECK(t.home.mobility.homeRecords().empty());
        CHECK(t.home.routes.empty());
    }
    {
        // the link comes up without P25 roaming
        LoneHome t;
        writeText(t.path, validFile(LOAD_MS + 60000U));
        REQUIRE(t.home.mobility.loadState(LOAD_MS));
        t.home.mobility.linkUp(B_TO_A, false, true, 0xDEE00U, 0x13BU);
        CHECK(t.home.mobility.homeRecords().empty());
    }
    {
        // another link coming up leaves it restored
        LoneHome t;
        writeText(t.path, validFile(LOAD_MS + 60000U));
        REQUIRE(t.home.mobility.loadState(LOAD_MS));
        t.home.mobility.linkUp(B_TO_C, true, true, 0xDEE00U, 0x222U);
        REQUIRE(t.home.mobility.homeRecords().size() == 1U);
        CHECK(t.home.mobility.homeRecords()[0U].restored);
    }
    {
        // a site host link of this system carries only the RFSS it logged in as
        LoneHome t;
        writeText(t.path, "DVMP25ROAMSTATE,1,DEE00,911\nH,1000000,DEE00,911,02,1001,0," + future + "\nEND,1,0\n");
        REQUIRE(t.home.mobility.loadState(LOAD_MS));
        t.home.mobility.linkUp(A_HOST, true, false, 0xDEE00U, 0x911U, false, ROAM_VERSION, false, false, 0x01U);
        CHECK(t.home.mobility.homeRecords().empty());

        LoneHome u;
        writeText(u.path, "DVMP25ROAMSTATE,1,DEE00,911\nH,1000000,DEE00,911,02,1001,0," + future + "\nEND,1,0\n");
        REQUIRE(u.home.mobility.loadState(LOAD_MS));
        u.home.mobility.linkUp(A_HOST, true, false, 0xDEE00U, 0x911U, false, ROAM_VERSION, false, false, 0x02U);
        P25RoamingService::HomeRecord rec;
        REQUIRE(u.home.mobility.homeRecord(ROAMER, rec));
        CHECK(u.home.routes[ROAMER.pack()] == A_HOST);
    }
    {
        // a link already up when the file is loaded settles its records at once
        LoneHome t;
        writeText(t.path, validFile(LOAD_MS + 60000U));
        t.home.mobility.linkUp(B_TO_A, true, true, 0xDEE00U, 0x13BU);
        REQUIRE(t.home.mobility.loadState(LOAD_MS));
        P25RoamingService::HomeRecord rec;
        REQUIRE(t.home.mobility.homeRecord(ROAMER, rec));
        CHECK(t.home.routes[ROAMER.pack()] == B_TO_A);
    }
}

TEST_CASE("Home state file: inhibit records and a pending uninhibit survive a restart and act as before", "[p25][fne][roaming][persist]")
{
    Persisted t;
    REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(t.hostA.client.requestRegistration(ROAMER2, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(t.hostA.client.isRoamer(ROAMER));
    REQUIRE(t.hostA.client.isRoamer(ROAMER2));
    t.b->mobility.recordRadioUninhibitPending(ROAMER.unitId);
    t.b->mobility.recordRadioInhibit(ROAMER2.unitId);

    REQUIRE(t.restartHome());
    CHECK(t.b->mobility.isUninhibitPending(ROAMER.unitId));
    CHECK(t.b->mobility.isHomeUnitInhibited(ROAMER2.unitId));

    // A's registrations sent again on link up are refreshes, not the units making their presence known
    t.reconnectA();
    t.fabric.advance(1000U);
    CHECK(t.fabric.count("B>A", NET_SUBFUNC::ROAM_SD_REQ) == 0U);

    // the pending uninhibit is started again when the unit next registers (TIA-102.AABD-B 13.4.1)
    REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    t.fabric.advance(200U);
    CHECK(t.fabric.count("B>A", NET_SUBFUNC::ROAM_SD_REQ) >= 1U);

    // the inhibited unit's profile says so wherever it registers (BACA 3.8.2.15)
    REQUIRE(t.hostA.client.requestRegistration(ROAMER2, true) == RoamingClient::RequestResult::SENT);
    REQUIRE_FALSE(t.hostA.profiles.empty());
    CHECK(t.hostA.profiles.back().inhibited);
}

TEST_CASE("Home state file: written atomically, owner-only, rate limited, and replaced over a stale temporary file",
    "[p25][fne][roaming][persist]")
{
    LoneHome t;

    // nothing changed: no file is written, even when forced
    CHECK_FALSE(t.home.mobility.saveState(10000U, true));
    CHECK(t.dir.entries().empty());

    t.home.mobility.recordRadioInhibit(1000001U);
    CHECK(t.home.mobility.saveState(10000U));
    struct stat st;
    REQUIRE(::stat(t.path.c_str(), &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);
    CHECK(t.dir.entries().size() == 1U);

    // a change within the save interval waits for it, unless forced
    t.home.mobility.recordRadioUninhibitPending(1000001U);
    CHECK_FALSE(t.home.mobility.saveState(10000U + ROAM_STATE_SAVE_INTERVAL_MS - 1U));
    CHECK(t.home.mobility.saveState(10000U + ROAM_STATE_SAVE_INTERVAL_MS));
    CHECK(readText(t.path).find("I,1000001,UNINHIBIT_PENDING\n") != std::string::npos);

    t.home.mobility.recordRadioUninhibit(1000001U);
    CHECK_FALSE(t.home.mobility.saveState(16000U));
    CHECK(t.home.mobility.saveState(16000U, true));
    CHECK(readText(t.path).find("I,") == std::string::npos);

    // a temporary file left by an interrupted save, readable by others, is replaced and never kept
    writeText(t.path + ".tmp", "junk");
    REQUIRE(::chmod((t.path + ".tmp").c_str(), 0644) == 0);
    t.home.mobility.recordRadioInhibit(1000002U);
    CHECK(t.home.mobility.saveState(30000U, true));
    REQUIRE(::stat(t.path.c_str(), &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);
    CHECK(t.dir.entries().size() == 1U);

    // a save that cannot be written leaves the service running and tries again later
    LoneHome bad;
    bad.home.mobility.setStateFile(bad.dir.file("missing-dir/state.dat"));
    bad.home.mobility.recordRadioInhibit(1000001U);
    CHECK_FALSE(bad.home.mobility.saveState(10000U, true));
    CHECK(bad.home.mobility.isHomeUnitInhibited(1000001U));
    CHECK(bad.dir.entries().empty());
}

TEST_CASE("Home state file: without a file nothing is read or written and a restart forgets the records as before",
    "[p25][fne][roaming][persist]")
{
    Persisted t(false);
    REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    t.b->mobility.recordRadioInhibit(INHIBITED_UNIT);
    t.fabric.advance(10000U);
    CHECK_FALSE(t.b->mobility.saveState(t.fabric.now, true));

    CHECK_FALSE(t.restartHome());
    CHECK(t.b->mobility.homeRecords().empty());
    CHECK_FALSE(t.b->mobility.isHomeUnitInhibited(INHIBITED_UNIT));
    CHECK(t.dir.entries().empty());

    // the serving side registers the roamer again on link up, as without the file
    t.reconnectA();
    t.fabric.advance(500U);
    P25RoamingService::HomeRecord rec;
    REQUIRE(t.b->mobility.homeRecord(ROAMER, rec));
    CHECK(rec.serving == HOST_A_RFSS);
    CHECK(t.dir.entries().empty());

    // with no system identity nothing is loaded or saved either
    LoneHome off;
    writeText(off.path, validFile(LOAD_MS + 60000U));
    off.home.mobility.setIdentity(0U, 0U, ROAM_DEFAULT_EXPIRES);
    CHECK_FALSE(off.home.mobility.loadState(LOAD_MS));
    CHECK(off.home.mobility.homeRecords().empty());
}
