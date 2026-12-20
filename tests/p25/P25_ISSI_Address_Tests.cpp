// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/ISSIDefines.h"
#include "common/p25/issi/ISSIDomain.h"
#include "common/p25/issi/ISSIUri.h"

#include <catch2/catch_test_macros.hpp>

#include <string>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// Known answers are the domain names and URIs written in the TIA-102.CACC conformance procedures and the
// TIA-102.BACA-B / TIA-102.BACD-B examples; only the field values are used.

TEST_CASE("ISSI domain names decode and encode per TIA-102.BACA-B 3.4.1.1", "[p25][issi][sip]")
{
    SECTION("rfss-name of a conformance test RFSS") {
        ISSIDomain domain;
        REQUIRE(domain.decode("02.002.00002.p25dr"));
        REQUIRE(domain.getType() == DomainType::RFSS);
        REQUIRE(domain.getRFSSId() == 0x02U);
        REQUIRE(domain.getSysId() == 0x002U);
        REQUIRE(domain.getWACNId() == 0x00002U);

        std::string text;
        REQUIRE(domain.encode(text));
        REQUIRE(text == "02.002.00002.p25dr");
    }

    SECTION("rfss-name of the BACA-B capability polling example") {
        ISSIDomain domain;
        REQUIRE(domain.decode("11.111.99999.p25dr"));
        REQUIRE(domain.getRFSSId() == 0x11U);
        REQUIRE(domain.getSysId() == 0x111U);
        REQUIRE(domain.getWACNId() == 0x99999U);
    }

    SECTION("lower case digits are read and written back in upper case") {
        ISSIDomain domain;
        REQUIRE(domain.decode("01.ad5.00001.p25dr"));
        REQUIRE(domain.getSysId() == 0xAD5U);

        std::string text;
        REQUIRE(domain.encode(text));
        REQUIRE(text == "01.AD5.00001.p25dr");
    }

    SECTION("the literal alone and a system-name") {
        ISSIDomain bare;
        REQUIRE(bare.decode("p25dr"));
        REQUIRE(bare.getType() == DomainType::BARE);
        REQUIRE(bare.decode("P25DR"));

        ISSIDomain system;
        REQUIRE(system.decode("002.00002.p25dr"));
        REQUIRE(system.getType() == DomainType::SYSTEM);
        REQUIRE(system == ISSIDomain::system(0x00002U, 0x002U));

        std::string text;
        REQUIRE(ISSIDomain().encode(text));
        REQUIRE(text == "p25dr");
        REQUIRE(ISSIDomain::system(0x00002U, 0x002U).encode(text));
        REQUIRE(text == "002.00002.p25dr");
    }

    SECTION("an RFSS ID above 255 takes four digits and only then") {
        std::string text;
        REQUIRE(ISSIDomain::rfss(0x00002U, 0x002U, 0x100U).encode(text));
        REQUIRE(text == "0100.002.00002.p25dr");
        REQUIRE(ISSIDomain::rfss(0x00002U, 0x002U, 0xFFFFU).encode(text));
        REQUIRE(text == "FFFF.002.00002.p25dr");
        REQUIRE(ISSIDomain::rfss(0x00002U, 0x002U, 0xFEU).encode(text));
        REQUIRE(text == "FE.002.00002.p25dr");

        ISSIDomain domain;
        REQUIRE(domain.decode("0100.002.00002.p25dr"));
        REQUIRE(domain.getRFSSId() == 0x100U);
        REQUIRE_FALSE(domain.decode("00FE.002.00002.p25dr"));
    }

    SECTION("reserved and out of range fields are refused on encode") {
        std::string text = "unchanged";
        REQUIRE_FALSE(ISSIDomain::rfss(0x00002U, 0x002U, 0x00U).encode(text));
        REQUIRE_FALSE(ISSIDomain::rfss(0x00002U, 0x002U, 0xFFU).encode(text));
        REQUIRE_FALSE(ISSIDomain::rfss(0x00002U, 0x002U, 0x10000U).encode(text));
        REQUIRE_FALSE(ISSIDomain::system(0x100000U, 0x002U).encode(text));
        REQUIRE_FALSE(ISSIDomain::system(0x00002U, 0x1000U).encode(text));
        REQUIRE(text == "unchanged");

        REQUIRE(ISSIDomain::system(0xFFFFFU, 0xFFFU).encode(text));
        REQUIRE(text == "FFF.FFFFF.p25dr");
    }

    SECTION("malformed names are refused and leave the instance unchanged") {
        const char* const malformed[] = {
            "", "p25dr.", ".p25dr", "p25d", "02.002.00002.p25d", "00.002.00002.p25dr", "FF.002.00002.p25dr",
            "1.002.00002.p25dr", "002.002.00002.p25dr", "02.02.00002.p25dr", "02.002.0002.p25dr",
            "02..00002.p25dr", "0G.002.00002.p25dr", "02.002.00002.00002.p25dr", "00002.p25dr",
            "02.002.00002.example.com"
        };

        ISSIDomain domain = ISSIDomain::rfss(0x00002U, 0x002U, 0x02U);
        for (const char* text : malformed) {
            INFO(text);
            REQUIRE_FALSE(domain.decode(text));
            REQUIRE(domain == ISSIDomain::rfss(0x00002U, 0x002U, 0x02U));
        }

        REQUIRE_FALSE(domain.decode(std::string(ISSI_URI_MAX_LENGTH + 1U, 'a')));
    }
}

TEST_CASE("ISSI SIP URIs decode and encode per TIA-102.BACA-B 3.4", "[p25][issi][sip]")
{
    SECTION("SU URI from a conformance registration") {
        const std::string text = "sip:00002002000011@02.002.00002.p25dr;user=TIA-P25-SU";

        ISSIUri uri;
        REQUIRE(uri.decode(text));
        REQUIRE(uri.getRadical() == RadicalType::SUID);
        REQUIRE(uri.getWACNId() == 0x00002U);
        REQUIRE(uri.getSysId() == 0x002U);
        REQUIRE(uri.getId() == 0x000011U);
        REQUIRE(uri.getDomain() == ISSIDomain::rfss(0x00002U, 0x002U, 0x02U));
        REQUIRE(uri.getUser() == UserType::SU);
        REQUIRE_FALSE(uri.getLooseRoute());

        std::string encoded;
        REQUIRE(uri.encode(encoded));
        REQUIRE(encoded == text);
        REQUIRE(uri == ISSIUri::su(0x00002U, 0x002U, 0x000011U, ISSIDomain::rfss(0x00002U, 0x002U, 0x02U), UserType::SU));
    }

    SECTION("SG URI from a conformance group call") {
        const std::string text = "sip:000020020064@03.003.00003.p25dr;user=TIA-P25-SG";

        ISSIUri uri;
        REQUIRE(uri.decode(text));
        REQUIRE(uri.getRadical() == RadicalType::SGID);
        REQUIRE(uri.getId() == 0x0064U);
        REQUIRE(uri.getUser() == UserType::SG);

        std::string encoded;
        REQUIRE(uri.encode(encoded));
        REQUIRE(encoded == text);
    }

    SECTION("lower case su-id on the bare domain is written back in upper case") {
        ISSIUri uri;
        REQUIRE(uri.decode("sip:00001ad5000011@p25dr;user=TIA-P25-SU"));
        REQUIRE(uri.getWACNId() == 0x00001U);
        REQUIRE(uri.getSysId() == 0xAD5U);
        REQUIRE(uri.getDomain().getType() == DomainType::BARE);

        std::string encoded;
        REQUIRE(uri.encode(encoded));
        REQUIRE(encoded == "sip:00001AD5000011@p25dr;user=TIA-P25-SU");
    }

    SECTION("fixed radicals of Route, OPTIONS and supplementary data") {
        const std::string groupCall = "sip:TIA-P25-Groupcall@02.002.00002.p25dr;lr";
        const std::string u2uOrig = "sip:TIA-P25-U2Uorig@02.002.00002.p25dr;lr";
        const std::string capability = "sip:TIA-P25-RFSSCapability@11.111.99999.p25dr;user=TIA-P25-RFSS";
        const std::string sdmSap = "sip:TIA-P25-SDMsap@0A.002.00001.p25dr";

        ISSIUri uri;
        std::string encoded;

        REQUIRE(uri.decode(groupCall));
        REQUIRE(uri.getRadical() == RadicalType::GROUP_CALL);
        REQUIRE(uri.getLooseRoute());
        REQUIRE(uri.encode(encoded));
        REQUIRE(encoded == groupCall);

        REQUIRE(uri.decode(u2uOrig));
        REQUIRE(uri.getRadical() == RadicalType::U2U_ORIG);
        REQUIRE(uri.encode(encoded));
        REQUIRE(encoded == u2uOrig);

        REQUIRE(uri.decode(capability));
        REQUIRE(uri.getRadical() == RadicalType::RFSS_CAPABILITY);
        REQUIRE(uri.getUser() == UserType::RFSS);
        REQUIRE(uri.encode(encoded));
        REQUIRE(encoded == capability);

        REQUIRE(uri.decode(sdmSap));
        REQUIRE(uri.getRadical() == RadicalType::SDM_SAP);
        REQUIRE(uri.getDomain().getRFSSId() == 0x0AU);
        REQUIRE(uri.encode(encoded));
        REQUIRE(encoded == sdmSap);

        REQUIRE(ISSIUri::named(RadicalType::U2U_DEST, ISSIDomain::rfss(0x00003U, 0x003U, 0x03U), UserType::NONE, true).encode(encoded));
        REQUIRE(encoded == "sip:TIA-P25-U2Udest@03.003.00003.p25dr;lr");
    }

    SECTION("REGISTER Request-URI names the domain alone") {
        ISSIUri uri;
        REQUIRE(uri.decode("sip:02.002.00002.p25dr"));
        REQUIRE(uri.getRadical() == RadicalType::NONE);
        REQUIRE(uri == ISSIUri::domainOnly(ISSIDomain::rfss(0x00002U, 0x002U, 0x02U)));

        std::string encoded;
        REQUIRE(uri.encode(encoded));
        REQUIRE(encoded == "sip:02.002.00002.p25dr");
    }

    SECTION("case, other parameters and an lr value are tolerated") {
        ISSIUri uri;
        REQUIRE(uri.decode("SIP:tia-p25-groupcall@02.002.00002.P25DR;transport=udp;LR=on"));
        REQUIRE(uri.getRadical() == RadicalType::GROUP_CALL);
        REQUIRE(uri.getLooseRoute());

        std::string encoded;
        REQUIRE(uri.encode(encoded));
        REQUIRE(encoded == "sip:TIA-P25-Groupcall@02.002.00002.p25dr;lr");

        REQUIRE(uri.decode("sip:00002002000011@02.002.00002.p25dr;user=tia-p25-sd-su"));
        REQUIRE(uri.getUser() == UserType::SD_SU);
    }

    SECTION("every user type pairs only with the radical it can name") {
        const ISSIDomain domain = ISSIDomain::rfss(0x00002U, 0x002U, 0x02U);
        std::string encoded;

        const UserType::E suTypes[] = { UserType::SU, UserType::SD_SU, UserType::SDMON_SU };
        for (UserType::E user : suTypes) {
            REQUIRE(ISSIUri::su(0x00002U, 0x002U, 0x11U, domain, user).encode(encoded));
            REQUIRE_FALSE(ISSIUri::sg(0x00002U, 0x002U, 0x64U, domain, user).encode(encoded));
        }

        const UserType::E sgTypes[] = { UserType::SG, UserType::SD_SG, UserType::SD_SGFNE, UserType::SDMON_SG, UserType::SDMON_SGFNE };
        for (UserType::E user : sgTypes) {
            REQUIRE(ISSIUri::sg(0x00002U, 0x002U, 0x64U, domain, user).encode(encoded));
            REQUIRE_FALSE(ISSIUri::su(0x00002U, 0x002U, 0x11U, domain, user).encode(encoded));
        }

        REQUIRE_FALSE(ISSIUri::named(RadicalType::GROUP_CALL, domain, UserType::RFSS, true).encode(encoded));
        REQUIRE_FALSE(ISSIUri::named(RadicalType::RFSS_CAPABILITY, domain, UserType::SU, false).encode(encoded));
        REQUIRE_FALSE(ISSIUri::domainOnly(domain).decode("sip:00002002000011@02.002.00002.p25dr;user=TIA-P25-SG"));
    }

    SECTION("identifier ranges are enforced on encode") {
        const ISSIDomain domain;
        std::string encoded = "unchanged";

        REQUIRE(ISSIUri::su(0xFFFFFU, 0xFFFU, 0xFFFFFFU, domain, UserType::SU).encode(encoded));
        REQUIRE(encoded == "sip:FFFFFFFFFFFFFF@p25dr;user=TIA-P25-SU");
        REQUIRE(ISSIUri::sg(0xFFFFFU, 0xFFFU, 0xFFFFU, domain, UserType::SG).encode(encoded));
        REQUIRE(encoded == "sip:FFFFFFFFFFFF@p25dr;user=TIA-P25-SG");

        encoded = "unchanged";
        REQUIRE_FALSE(ISSIUri::su(0x00002U, 0x002U, 0x1000000U, domain, UserType::SU).encode(encoded));
        REQUIRE_FALSE(ISSIUri::sg(0x00002U, 0x002U, 0x10000U, domain, UserType::SG).encode(encoded));
        REQUIRE_FALSE(ISSIUri::su(0x100000U, 0x002U, 0x11U, domain, UserType::SU).encode(encoded));
        REQUIRE_FALSE(ISSIUri::sg(0x00002U, 0x1000U, 0x64U, domain, UserType::SG).encode(encoded));
        REQUIRE_FALSE(ISSIUri::domainOnly(ISSIDomain::rfss(0x00002U, 0x002U, 0xFFU)).encode(encoded));
        REQUIRE(encoded == "unchanged");
    }

    SECTION("malformed and unsupported URIs are refused and leave the instance unchanged") {
        const char* const malformed[] = {
            "", "sip:", "sips:00002002000011@02.002.00002.p25dr;user=TIA-P25-SU", "tel:00002002000011",
            "sip:000020020064@@03.003.00003.p25dr;user=TIA-P25-SG",             // doubled "@" in a CACC example
            "sip:@02.002.00002.p25dr", "sip:00002002000011@", "sip:0000200200001@02.002.00002.p25dr",
            "sip:0000200200001G@02.002.00002.p25dr", "sip:00002002000011@192.0.2.1",
            "sip:00002002000011@02.002.00002.p25dr:5060",
            "sip:000020020000111@02.002.00002.p25dr;user=TIA-P25-PD-SNC",     // packet data is not supported
            "sip:00002002000011@02.002.00002.p25dr;user=TIA-P25-FOO",
            "sip:00002002000011@02.002.00002.p25dr;user=TIA-P25-SU;user=TIA-P25-SU",
            "sip:00002002000011@02.002.00002.p25dr;user", "sip:00002002000011@02.002.00002.p25dr;",
            "sip:00002002000011@02.002.00002.p25dr;;lr", "sip:00002002000011@02.002.00002.p25dr;=x",
            "sip:TIA-P25-Unknown@02.002.00002.p25dr"
        };

        const ISSIUri original = ISSIUri::su(0x00002U, 0x002U, 0x11U, ISSIDomain::rfss(0x00002U, 0x002U, 0x02U), UserType::SU);
        ISSIUri uri = original;
        for (const char* text : malformed) {
            INFO(text);
            REQUIRE_FALSE(uri.decode(text));
            REQUIRE(uri == original);
        }

        REQUIRE_FALSE(uri.decode("sip:" + std::string(ISSI_URI_MAX_LENGTH, 'a')));
    }
}
