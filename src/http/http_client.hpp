#pragma once

#include <string>
#include <stdexcept>
#include <thread>
#include <chrono>

// cpp-httplib — bundled with DuckDB in third_party/httplib/httplib.hpp
// CPPHTTPLIB_OPENSSL_SUPPORT is defined in CMakeLists.txt to enable HTTPS.
// The bundled version uses a renamed namespace to avoid symbol conflicts.
#include "httplib.hpp"
#include <cstdlib>
#include <string>
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
namespace httplib = duckdb_httplib_openssl; // NOLINT
#else
namespace httplib = duckdb_httplib; // NOLINT
#endif

namespace duckdb {

//! A non-retriable non-2xx HTTP response. Carries the status code so callers
//! can dispatch on it (e.g. treat a 400 validation rejection differently from
//! auth or server errors) instead of substring-matching the message text.
class KeboolaHttpError : public std::runtime_error {
public:
    KeboolaHttpError(int status, const std::string &message, const std::string &body = "")
        : std::runtime_error(message), status_(status), body_(body) {}

    int status() const {
        return status_;
    }

    //! Raw response body, e.g. a Storage API error object with `code` and `params`.
    const std::string &body() const {
        return body_;
    }

private:
    int status_;
    std::string body_;
};


//! Host part of a URL such as "https://user@host:443/path" -> "host".
inline std::string KeboolaUrlHost(std::string url) {
    auto scheme = url.find("://");
    if (scheme != std::string::npos) url = url.substr(scheme + 3);
    url = url.substr(0, url.find_first_of("/?#"));
    auto at = url.rfind('@');
    if (at != std::string::npos) url = url.substr(at + 1);
    if (!url.empty() && url[0] == '[') return url.substr(1, url.find(']') - 1);
    return url.substr(0, url.find(':'));
}

//! True when NO_PROXY / no_proxy lists `host` ("*", exact names, or domain suffixes).
inline bool KeboolaNoProxy(const std::string &host) {
    const char *np = std::getenv("NO_PROXY");
    if (!np || !*np) np = std::getenv("no_proxy");
    if (!np || !*np) return false;
    std::string list(np);
    size_t pos = 0;
    while (pos <= list.size()) {
        size_t comma = list.find(',', pos);
        std::string entry = list.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
        pos = comma == std::string::npos ? list.size() + 1 : comma + 1;
        entry.erase(0, entry.find_first_not_of(" \t"));
        entry.erase(entry.find_last_not_of(" \t") + 1);
        if (entry.empty()) continue;
        if (entry == "*") return true;
        if (entry[0] == '*') entry.erase(0, 1);
        if (!entry.empty() && entry[0] == '.') entry.erase(0, 1);
        if (entry.empty()) continue;
        if (host == entry) return true;
        if (host.size() > entry.size() &&
            host.compare(host.size() - entry.size(), entry.size(), entry) == 0 &&
            host[host.size() - entry.size() - 1] == '.') {
            return true;
        }
    }
    return false;
}

//! cpp-httplib ignores the standard proxy / CA environment variables, which
//! breaks the extension behind corporate egress proxies. Apply them here:
//! HTTPS_PROXY / https_proxy for https:// targets (optionally with
//! user:password@), NO_PROXY / no_proxy, and SSL_CERT_FILE for a custom CA
//! bundle.
template <typename C>
inline void KeboolaConfigureClientFromEnv(C &cli, const std::string &target_url) {
    // HTTPS_PROXY governs https:// targets only (plain-http URLs, e.g. a local
    // fake Storage API in tests, connect directly).
    const bool is_https = target_url.compare(0, 8, "https://") == 0;
    const char *proxy = is_https ? std::getenv("HTTPS_PROXY") : nullptr;
    if (is_https && (!proxy || !*proxy)) proxy = std::getenv("https_proxy");
    if (proxy && *proxy && !KeboolaNoProxy(KeboolaUrlHost(target_url))) {
        std::string p(proxy);
        auto scheme = p.find("://");
        if (scheme != std::string::npos) p = p.substr(scheme + 3);
        p = p.substr(0, p.find('/'));
        auto at = p.rfind('@');
        if (at != std::string::npos) {
            std::string creds = p.substr(0, at);
            p = p.substr(at + 1);
            auto sep = creds.find(':');
            cli.set_proxy_basic_auth(creds.substr(0, sep),
                                     sep == std::string::npos ? std::string() : creds.substr(sep + 1));
        }
        auto colon = p.rfind(':');
        std::string host = colon == std::string::npos ? p : p.substr(0, colon);
        int port = colon == std::string::npos ? 80 : std::atoi(p.c_str() + colon + 1);
        cli.set_proxy(host, port);
    }
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
    const char *ca = std::getenv("SSL_CERT_FILE");
    if (ca && *ca) cli.set_ca_cert_path(ca);
#endif
}

//! Lightweight HTTPS client wrapping cpp-httplib.
//! Automatically adds X-StorageApi-Token header and retries on transient errors.
//! Supports https:// URLs (SSL required).
class KeboolaHttpClient {
public:
    //! Identify this client to the Keboola platform. Without it, requests go
    //! out with cpp-httplib's default User-Agent, which makes extension
    //! traffic impossible to attribute in stack-side logs.
    static const char *UserAgent() {
#ifdef EXT_VERSION_KEBOOLA
        return "keboola-duckdb-extension/" EXT_VERSION_KEBOOLA;
#else
        return "keboola-duckdb-extension/dev";
#endif
    }

    //! base_url must include the scheme, e.g. "https://connection.keboola.com"
    KeboolaHttpClient(const std::string &base_url, const std::string &token)
        : base_url_(base_url), token_(token) {}

    //! HTTP GET — returns response body on success, throws on failure.
    std::string Get(const std::string &path) {
        return ExecuteWithRetry([&](httplib::Client &cli) {
            httplib::Headers headers = {{"X-StorageApi-Token", token_},
                                        {"User-Agent", UserAgent()}};
            return cli.Get(path.c_str(), headers);
        });
    }

    //! HTTP POST with a body.
    std::string Post(const std::string &path, const std::string &body,
                     const std::string &content_type = "application/json") {
        return ExecuteWithRetry([&](httplib::Client &cli) {
            httplib::Headers headers = {{"X-StorageApi-Token", token_},
                                        {"User-Agent", UserAgent()}};
            return cli.Post(path.c_str(), headers, body, content_type.c_str());
        });
    }

    //! HTTP DELETE (no body).
    std::string Delete(const std::string &path) {
        return ExecuteWithRetry([&](httplib::Client &cli) {
            httplib::Headers headers = {{"X-StorageApi-Token", token_},
                                        {"User-Agent", UserAgent()}};
            return cli.Delete(path.c_str(), headers);
        });
    }

    //! HTTP DELETE with a JSON body (required by newer Keboola GCP API endpoints).
    std::string Delete(const std::string &path, const std::string &body,
                       const std::string &content_type = "application/json") {
        return ExecuteWithRetry([&](httplib::Client &cli) {
            httplib::Headers headers = {{"X-StorageApi-Token", token_},
                                        {"User-Agent", UserAgent()}};
            return cli.Delete(path.c_str(), headers, body, content_type.c_str());
        });
    }

private:
    std::string base_url_;
    std::string token_;

    static constexpr int MAX_RETRIES = 3;

    //! Execute an HTTP operation with exponential-backoff retry on 5xx / network errors.
    //! Fn must accept (httplib::Client&) and return httplib::Result.
    template <typename Fn>
    std::string ExecuteWithRetry(Fn fn) {
        // httplib::Client(url) automatically selects SSL when the URL starts with https://
        httplib::Client cli(base_url_.c_str());
        cli.set_follow_location(true);
        KeboolaConfigureClientFromEnv(cli, base_url_);
        cli.set_connection_timeout(30);
        cli.set_read_timeout(120);  // large bulk responses (e.g. 5000+ tables) may need more time
        cli.set_write_timeout(60);
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
        // Accept the server's certificate (Keboola uses a valid public CA)
        cli.enable_server_certificate_verification(true);
#endif

        // Exponential backoff delays: 500ms, 1000ms, 2000ms
        static constexpr int BACKOFF_MS[] = {500, 1000, 2000};
        std::string last_error;

        for (int attempt = 0; attempt < MAX_RETRIES; ++attempt) {
            if (attempt > 0) {
                int delay = BACKOFF_MS[attempt - 1];
                std::this_thread::sleep_for(std::chrono::milliseconds(delay));
            }

            httplib::Result res = fn(cli);

            if (!res) {
                // Network-level error — retry
                last_error = "attempt " + std::to_string(attempt + 1) + "/" +
                             std::to_string(MAX_RETRIES) + " failed: network error: " +
                             httplib::to_string(res.error());
                continue;
            }

            // 429 (rate limit) or 5xx — retry
            if (res->status == 429 ||
                (res->status >= 500 && res->status < 600)) {
                last_error = "attempt " + std::to_string(attempt + 1) + "/" +
                             std::to_string(MAX_RETRIES) + " failed: HTTP " +
                             std::to_string(res->status) + ": " + res->body;
                continue;
            }

            // 4xx — throw immediately (not retriable)
            if (res->status == 401 || res->status == 403) {
                throw KeboolaHttpError(res->status, "Keboola authentication failed: invalid token", res->body);
            }

            if (res->status < 200 || res->status >= 300) {
                throw KeboolaHttpError(res->status, "Keboola HTTP error " + std::to_string(res->status) +
                                                        ": " + res->body,
                                       res->body);
            }

            return res->body;
        }

        throw std::runtime_error("Keboola API: " + last_error);
    }
};

} // namespace duckdb
