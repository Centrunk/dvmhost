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

#include "common/edac/SHA256.h"
#include "common/restapi/http/HTTPPayload.h"
#include "fne/restapi/RESTAPI.h"
#include "fne/restapi/RESTDefines.h"

#include <asio.hpp>
#include <cstdio>
#include <iterator>
#include <string>

using namespace restapi::http;
using namespace fne_restapi;

namespace {
    // ---------------------------------------------------------------------------
    //  Global Variables
    // ---------------------------------------------------------------------------

    const std::string TEST_PASSWORD = "fne-rest-auth-test-password";

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Result of a raw HTTP exchange with the REST server.
     */
    struct RawResponse {
        int httpStatus = 0;                             //!< HTTP status code of the response line.
        json::object body;                              //!< Parsed JSON response body.
    };

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Reserves an available loopback port.
     * @returns uint16_t Port number.
     */
    uint16_t reserveLoopbackPort()
    {
        asio::io_service ioService;
        asio::ip::tcp::acceptor acceptor(ioService,
            asio::ip::tcp::endpoint(asio::ip::address_v4::loopback(), 0U));
        return acceptor.local_endpoint().port();
    }

    /**
     * @brief Sends one raw HTTP request.
     * @param port The port on which the REST API server is running.
     * @param method The HTTP method.
     * @param endpoint The REST API endpoint.
     * @param token Authentication token, or empty for none.
     * @param content Raw request body.
     * @returns RawResponse The HTTP status and parsed JSON body.
     */
    RawResponse sendRaw(uint16_t port, const std::string& method, const std::string& endpoint,
        const std::string& token, const std::string& content)
    {
        asio::io_service ioService;
        asio::ip::tcp::socket socket(ioService);
        socket.connect(asio::ip::tcp::endpoint(asio::ip::address_v4::loopback(), port));

        std::string request = method + " " + endpoint + " HTTP/1.1\r\nHost: 127.0.0.1\r\n";
        if (!token.empty())
            request += "X-DVM-Auth-Token: " + token + "\r\n";
        request += "Content-Type: application/json\r\nContent-Length: " + std::to_string(content.size()) + "\r\n\r\n" + content;
        asio::write(socket, asio::buffer(request));

        asio::streambuf buffer;
        asio::read_until(socket, buffer, "\r\n\r\n");
        std::istream stream(&buffer);

        RawResponse result;
        std::string line;
        std::getline(stream, line);
        REQUIRE(line.compare(0U, 9U, "HTTP/1.0 ") == 0);
        result.httpStatus = std::stoi(line.substr(9U, 3U));

        size_t length = 0U;
        while (std::getline(stream, line) && line != "\r") {
            if (line.compare(0U, 15U, "Content-Length:") == 0)
                length = std::stoul(line.substr(15U));
        }

        std::string body((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
        if (body.size() < length) {
            std::string rest(length - body.size(), '\0');
            asio::read(socket, asio::buffer(&rest[0], rest.size()));
            body += rest;
        }

        json::value value;
        REQUIRE(json::parse(value, body).empty());
        result.body = value.get<json::object>();
        return result;
    }

    /**
     * @brief Authenticates against the REST server over a raw socket.
     * @param port The port on which the REST API server is running.
     * @returns std::string Authentication token.
     */
    std::string authenticateRaw(uint16_t port)
    {
        uint8_t hash[32U];
        edac::SHA256 sha256;
        sha256.buffer(reinterpret_cast<const uint8_t*>(TEST_PASSWORD.data()), static_cast<uint32_t>(TEST_PASSWORD.size()), hash);

        char hex[65U];
        for (uint32_t i = 0U; i < 32U; i++)
            ::snprintf(hex + (i * 2U), 3U, "%02x", hash[i]);

        RawResponse rsp = sendRaw(port, HTTP_PUT, "/auth", "", std::string("{\"auth\":\"") + hex + "\"}");
        REQUIRE(rsp.httpStatus == 200);
        return rsp.body["token"].get<std::string>();
    }

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Scoped wrapper for the RESTAPI instance used in tests.
     */
    class ScopedRESTAPI {
    public:
        /**
         * @brief Initializes a new instance of the ScopedRESTAPI class.
         * @param port The port on which the REST API server will listen.
         */
        explicit ScopedRESTAPI(uint16_t port) :
            api("127.0.0.1", port, TEST_PASSWORD, "", "", false, nullptr, false)
        {
            api.setLookups(nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
            REQUIRE(api.open());
        }
        /**
         * @brief Finalizes a instance of the ScopedRESTAPI class.
         */
        ~ScopedRESTAPI() { api.close(); }

        fne_restapi::RESTAPI api;
    };

    /**
     * @brief Checks that a request is refused with the same HTTP status, JSON status and message as a sibling endpoint.
     * @param port The port on which the REST API server is running.
     * @param method The HTTP method of both endpoints.
     * @param roamingEndpoint The roaming endpoint under test.
     * @param siblingEndpoint An existing endpoint of the same method that requires authentication.
     * @param token Authentication token to present, or empty for none.
     * @param message The refusal message expected.
     */
    void expectRefusedAsSibling(uint16_t port, const std::string& method, const std::string& roamingEndpoint,
        const std::string& siblingEndpoint, const std::string& token, const std::string& message)
    {
        const std::string content = (method == HTTP_PUT) ? "{\"netId\":912896,\"sysId\":2321,\"unitId\":1000000}" : "";

        INFO(method << " " << roamingEndpoint << " token = '" << token << "'");
        RawResponse sibling = sendRaw(port, method, siblingEndpoint, token, content);
        REQUIRE(sibling.body["status"].get<int>() == HTTPPayload::UNAUTHORIZED);
        REQUIRE(sibling.body["message"].get<std::string>() == message);

        RawResponse roaming = sendRaw(port, method, roamingEndpoint, token, content);
        CHECK(roaming.httpStatus == sibling.httpStatus);
        CHECK(roaming.body["status"].get<int>() == HTTPPayload::UNAUTHORIZED);
        CHECK(roaming.body["message"].get<std::string>() == message);

        // nothing but the refusal is returned
        CHECK_FALSE(roaming.body["locations"].is<json::array>());
        CHECK_FALSE(roaming.body["served"].is<json::array>());
    }
} // namespace

TEST_CASE("FNE REST P25 roaming endpoints refuse a request without a token as a sibling endpoint does", "[fne][restapi][roaming][auth]")
{
    const uint16_t port = reserveLoopbackPort();
    ScopedRESTAPI server(port);

    expectRefusedAsSibling(port, HTTP_GET, FNE_GET_P25_ROAMING_LOCATIONS, FNE_GET_UNIT_REG_LIST, "", "no authentication token");
    expectRefusedAsSibling(port, HTTP_GET, FNE_GET_P25_ROAMING_SERVED, FNE_GET_UNIT_REG_LIST, "", "no authentication token");
    expectRefusedAsSibling(port, HTTP_PUT, FNE_PUT_P25_ROAMING_QUERY, FNE_PUT_RID_ADD, "", "no authentication token");
    expectRefusedAsSibling(port, HTTP_GET, FNE_GET_P25_ROAMING_ISGW, FNE_GET_UNIT_REG_LIST, "", "no authentication token");
    expectRefusedAsSibling(port, HTTP_PUT, FNE_PUT_P25_ROAMING_ISGW_SWITCH, FNE_PUT_RID_ADD, "", "no authentication token");
}

TEST_CASE("FNE REST P25 roaming endpoints refuse a token that was never issued as a sibling endpoint does", "[fne][restapi][roaming][auth]")
{
    const uint16_t port = reserveLoopbackPort();
    ScopedRESTAPI server(port);

    expectRefusedAsSibling(port, HTTP_GET, FNE_GET_P25_ROAMING_LOCATIONS, FNE_GET_UNIT_REG_LIST, "1234", "illegal authentication token");
    expectRefusedAsSibling(port, HTTP_GET, FNE_GET_P25_ROAMING_SERVED, FNE_GET_UNIT_REG_LIST, "1234", "illegal authentication token");
    expectRefusedAsSibling(port, HTTP_PUT, FNE_PUT_P25_ROAMING_QUERY, FNE_PUT_RID_ADD, "1234", "illegal authentication token");
    expectRefusedAsSibling(port, HTTP_GET, FNE_GET_P25_ROAMING_ISGW, FNE_GET_UNIT_REG_LIST, "1234", "illegal authentication token");
    expectRefusedAsSibling(port, HTTP_PUT, FNE_PUT_P25_ROAMING_ISGW_SWITCH, FNE_PUT_RID_ADD, "1234", "illegal authentication token");
}

TEST_CASE("FNE REST P25 roaming endpoints refuse a wrong token from an authenticated host as a sibling endpoint does", "[fne][restapi][roaming][auth]")
{
    const uint16_t port = reserveLoopbackPort();
    ScopedRESTAPI server(port);

    // a wrong token from a host holding a valid one devalidates that host, so each refusal starts from a fresh login
    const std::string wrong = "1234";
    const struct {
        const char* method;
        const char* roamingEndpoint;
        const char* siblingEndpoint;
    } cases[] = {
        { HTTP_GET, FNE_GET_P25_ROAMING_LOCATIONS, FNE_GET_UNIT_REG_LIST },
        { HTTP_GET, FNE_GET_P25_ROAMING_SERVED, FNE_GET_UNIT_REG_LIST },
        { HTTP_PUT, FNE_PUT_P25_ROAMING_QUERY, FNE_PUT_RID_ADD },
        { HTTP_GET, FNE_GET_P25_ROAMING_ISGW, FNE_GET_UNIT_REG_LIST },
        { HTTP_PUT, FNE_PUT_P25_ROAMING_ISGW_SWITCH, FNE_PUT_RID_ADD }
    };

    for (const auto& testCase : cases) {
        const std::string content = (std::string(testCase.method) == HTTP_PUT) ? "{\"netId\":912896,\"sysId\":2321,\"unitId\":1000000}" : "";
        INFO(testCase.method << " " << testCase.roamingEndpoint);

        authenticateRaw(port);
        RawResponse sibling = sendRaw(port, testCase.method, testCase.siblingEndpoint, wrong, content);
        REQUIRE(sibling.body["status"].get<int>() == HTTPPayload::UNAUTHORIZED);
        REQUIRE(sibling.body["message"].get<std::string>() == "invalid authentication token");

        authenticateRaw(port);
        RawResponse roaming = sendRaw(port, testCase.method, testCase.roamingEndpoint, wrong, content);
        CHECK(roaming.httpStatus == sibling.httpStatus);
        CHECK(roaming.body["status"].get<int>() == HTTPPayload::UNAUTHORIZED);
        CHECK(roaming.body["message"].get<std::string>() == "invalid authentication token");
    }
}
