// fix_client.cpp
// Build: g++ -std=c++11 fix_client.cpp -lssl -lcrypto -lpthread -O2 -o fix_client
// Requires OpenSSL 1.1.1+
//
// Features:
// - Load Ed25519 keys (private/public PEM), sign Logon<A> RawData(96)
// - Maintain FIX session: Logon, HeartBtInt, HeartBeat/TestRequest, Logout handling
// - Auto reconnect with backoff
// - TLS optional
// - MessageHandling(25035), optional ResponseMode(25036)

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #pragma comment(lib, "ws2_32.lib")
  #define close closesocket
  #define timegm _mkgmtime
#else
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <unistd.h>
  #include <netdb.h>
  #include <fcntl.h>
#endif

static const char SOH = '\x01';

// ============ Utilities ============
namespace util {

inline std::string replaceSOHWithPipe(const std::string& s) {
    std::string r = s;
    std::replace(r.begin(), r.end(), SOH, '|');
    return r;
}

inline std::string pad3(int v) {
    char buf[4];
    std::snprintf(buf, sizeof(buf), "%03d", v);
    return std::string(buf);
}

// UTC now: "YYYYMMDD-HH:MM:SS.mmm"
inline std::string now_utc_sending_time() {
    using namespace std::chrono;
    auto now = system_clock::now();
    auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;
    std::time_t tt = system_clock::to_time_t(now);
    std::tm tm_utc;
#ifdef _WIN32
    gmtime_s(&tm_utc, &tt);
#else
    gmtime_r(&tt, &tm_utc);
#endif
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04d%02d%02d-%02d:%02d:%02d.%03d",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec,
                  (int)ms.count());
    return std::string(buf);
}

inline std::string read_file(const std::string& path) {
    std::ifstream ifs(path.c_str(), std::ios::binary);
    if (!ifs) throw std::runtime_error("Failed to open: " + path);
    std::ostringstream oss; oss << ifs.rdbuf();
    return oss.str();
}

inline std::string compute_checksum(const std::string& msg_without_checksum) {
    unsigned int sum = 0;
    for (unsigned char c : msg_without_checksum) sum += c;
    return pad3(sum % 256);
}

} // namespace util

// ============ Ed25519 signer ============
class Ed25519Signer {
public:
    Ed25519Signer(): pkey_priv_(nullptr) {
        OPENSSL_init_ssl(0, nullptr);
        OPENSSL_init_crypto(0, nullptr);
    }
    ~Ed25519Signer() {
        if (pkey_priv_) EVP_PKEY_free(pkey_priv_);
    }

    bool loadPrivateKeyFromFile(const std::string& path, const std::string& passphrase = "") {
        std::string pem = util::read_file(path);
        BIO* bio = BIO_new_mem_buf(pem.data(), (int)pem.size());
        if (!bio) return false;
        EVP_PKEY* key = nullptr;
        if (passphrase.empty()) key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
        else key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, (void*)passphrase.c_str());
        BIO_free(bio);
        if (!key) return false;
        if (EVP_PKEY_base_id(key) != EVP_PKEY_ED25519) { EVP_PKEY_free(key); return false; }
        if (pkey_priv_) EVP_PKEY_free(pkey_priv_);
        pkey_priv_ = key;
        return true;
    }

    std::string signToBase64(const std::string& payload) const {
        if (!pkey_priv_) throw std::runtime_error("Private key not loaded");
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        if (!ctx) throw std::runtime_error("EVP_MD_CTX_new failed");
        size_t siglen = 0;
        if (EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, pkey_priv_) != 1) {
            EVP_MD_CTX_free(ctx); throw std::runtime_error("EVP_DigestSignInit failed");
        }
        if (EVP_DigestSign(ctx, nullptr, &siglen,
                           reinterpret_cast<const unsigned char*>(payload.data()),
                           payload.size()) != 1) {
            EVP_MD_CTX_free(ctx); throw std::runtime_error("EVP_DigestSign(size) failed");
        }
        std::vector<unsigned char> sig(siglen);
        if (EVP_DigestSign(ctx, sig.data(), &siglen,
                           reinterpret_cast<const unsigned char*>(payload.data()),
                           payload.size()) != 1) {
            EVP_MD_CTX_free(ctx); throw std::runtime_error("EVP_DigestSign failed");
        }
        EVP_MD_CTX_free(ctx);
        sig.resize(siglen);

        int outLen = 4 * ((int(sig.size()) + 2) / 3);
        std::string out(outLen, '\0');
        int actual = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(&out[0]),
                                     sig.data(), (int)sig.size());
        if (actual < 0) throw std::runtime_error("EVP_EncodeBlock failed");
        out.resize((size_t)actual);
        return out;
    }

private:
    EVP_PKEY* pkey_priv_;
};

// ============ FIX builder & parser ============
class FixMessageBuilder {
public:
    explicit FixMessageBuilder(std::string beginString = "FIX.4.4")
        : beginString_(std::move(beginString)) {}

    void set(int tag, const std::string& value) { tags_.push_back(std::make_pair(tag, value)); }
    void setInt(int tag, long long v) { set(tag, std::to_string(v)); }

    std::string build() const {
        std::ostringstream body;
        for (const auto& kv : tags_) body << kv.first << '=' << kv.second << SOH;
        std::string bodyStr = body.str();
        std::ostringstream prefix;
        prefix << "8=" << beginString_ << SOH
               << "9=" << bodyStr.size() << SOH;
        std::string headPlusBody = prefix.str() + bodyStr;
        std::string cks = util::compute_checksum(headPlusBody);
        std::ostringstream full;
        full << headPlusBody << "10=" << cks << SOH;
        return full.str();
    }

private:
    std::string beginString_;
    std::vector<std::pair<int, std::string>> tags_;
};

static std::map<int, std::string> parseFixToMap(const std::string& msg) {
    std::map<int, std::string> m;
    size_t start = 0;
    size_t end = 0;
    while ((end = msg.find(SOH, start)) != std::string::npos) {
        std::string kv = msg.substr(start, end - start);
        size_t eq = kv.find('=');
        if (eq != std::string::npos) {
            int tag = std::atoi(kv.substr(0, eq).c_str());
            std::string val = kv.substr(eq + 1);
            m[tag] = val;
        }
        start = end + 1;
        if (start >= msg.size()) break;
    }
    return m;
}

// ============ Networking (TCP/TLS) ============
class Connection {
public:
    Connection(): fd_(-1), ctx_(nullptr), ssl_(nullptr), useTLS_(true), verifyPeer_(true) {}
    ~Connection() { close(); }

    void setTLS(bool useTLS, bool verifyPeer=true) { useTLS_ = useTLS; verifyPeer_ = verifyPeer; }

    bool connectTo(const std::string& host, const std::string& port, std::string* errOut = nullptr) {
#ifdef _WIN32
        static bool wsaInited = false;
        if (!wsaInited) { WSADATA wsa; WSAStartup(MAKEWORD(2,2), &wsa); wsaInited = true; }
#endif
        struct addrinfo hints; std::memset(&hints, 0, sizeof(hints));
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_family = AF_UNSPEC;
        struct addrinfo* res = nullptr;
        int rc = getaddrinfo(host.c_str(), port.c_str(), &hints, &res);
        if (rc != 0) {
            if (errOut) *errOut = "getaddrinfo: " + std::string(gai_strerror(rc));
            return false;
        }
        int fd = -1;
        struct addrinfo* rp;
        for (rp = res; rp != nullptr; rp = rp->ai_next) {
            fd = (int)socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
            if (fd == -1) continue;
            if (::connect(fd, rp->ai_addr, (socklen_t)rp->ai_addrlen) == 0) break;
#ifdef _WIN32
            ::closesocket(fd);
#else
            ::close(fd);
#endif
            fd = -1;
        }
        freeaddrinfo(res);
        if (fd == -1) {
            if (errOut) *errOut = "connect failed";
            return false;
        }
        // Enable TCP keepalive (best-effort)
        int opt = 1;
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, (char*)&opt, sizeof(opt));

        fd_ = fd;
        if (useTLS_) {
            ctx_ = SSL_CTX_new(TLS_client_method());
            if (!ctx_) { if (errOut) *errOut = "SSL_CTX_new failed"; close(); return false; }
            if (verifyPeer_) {
                SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER, nullptr);
                SSL_CTX_set_default_verify_paths(ctx_);
            } else {
                SSL_CTX_set_verify(ctx_, SSL_VERIFY_NONE, nullptr);
            }
            ssl_ = SSL_new(ctx_);
            if (!ssl_) { if (errOut) *errOut = "SSL_new failed"; close(); return false; }
            SSL_set_fd(ssl_, fd_);
            SSL_set_tlsext_host_name(ssl_, host.c_str()); // SNI
            if (SSL_connect(ssl_) != 1) {
                if (errOut) {
                    unsigned long e = ERR_get_error();
                    char buf[256]; ERR_error_string_n(e, buf, sizeof(buf));
                    *errOut = std::string("SSL_connect failed: ") + buf;
                }
                close(); return false;
            }
        }
        return true;
    }

    ssize_t sendAll(const void* data, size_t len) {
        const uint8_t* p = reinterpret_cast<const uint8_t*>(data);
        size_t sent = 0;
        while (sent < len) {
            int n = 0;
            if (useTLS_) {
                n = SSL_write(ssl_, p + sent, (int)(len - sent));
            } else {
                n = (int)::send(fd_, (const char*)p + sent, (int)(len - sent), 0);
            }
            if (n <= 0) return -1;
            sent += (size_t)n;
        }
        return (ssize_t)sent;
    }

    // Read up to cap bytes; blocking
    ssize_t recvSome(void* buf, size_t cap) {
        int n = 0;
        if (useTLS_) {
            n = SSL_read(ssl_, buf, (int)cap);
        } else {
            n = (int)::recv(fd_, (char*)buf, (int)cap, 0);
        }
        return (ssize_t)n;
    }

    void close() {
        if (ssl_) { SSL_shutdown(ssl_); SSL_free(ssl_); ssl_ = nullptr; }
        if (ctx_) { SSL_CTX_free(ctx_); ctx_ = nullptr; }
        if (fd_ != -1) {
#ifdef _WIN32
            ::closesocket(fd_);
#else
            ::close(fd_);
#endif
            fd_ = -1;
        }
    }

private:
    int fd_;
    SSL_CTX* ctx_;
    SSL* ssl_;
    bool useTLS_;
    bool verifyPeer_;
};

// ============ FIX Session ============
enum class MessageHandlingMode { UNORDERED=1, SEQUENTIAL=2 };

struct SessionConfig {
    std::string host;
    std::string port;
    bool useTLS = true;
    bool verifyPeer = true;

    std::string senderCompID; // 49
    std::string targetCompID; // 56
    std::string apiKey;       // 553

    int heartBtInt = 30;      // 108
    MessageHandlingMode handling = MessageHandlingMode::UNORDERED; // 25035
    bool hasResponseMode = false;
    int responseMode = 1;     // 25036: 1 EVERYTHING, 2 ONLY_ACKS

    // Your key paths
    std::string privateKeyPath = "/Users/yucai/LOCAL_DATA/CODE/keypair/Private_key.txt";
    std::string publicKeyPath  = "/Users/yucai/LOCAL_DATA/CODE/keypair/Public_key.txt";
};

class FixSession {
public:
    FixSession(const SessionConfig& cfg, Ed25519Signer* signer)
        : cfg_(cfg), signer_(signer),
          outgoingSeq_(1), expectedIncomingSeq_(1),
          stop_(false), loggedIn_(false),
          testPending_(false), currentConn_(nullptr) {}

    void run() {
        std::string err;
        Connection conn;
        conn.setTLS(cfg_.useTLS, cfg_.verifyPeer);
        if (!conn.connectTo(cfg_.host, cfg_.port, &err)) {
            std::cerr << "[ERR] connect: " << err << std::endl;
            return;
        }
        std::cout << "[INFO] Connected to " << cfg_.host << ":" << cfg_.port
                  << (cfg_.useTLS ? " via TLS" : " (plain TCP)") << std::endl;

        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = false;
            loggedIn_ = false;
            testPending_ = false;
            testReqID_.clear();
            lastSend_ = std::chrono::steady_clock::now();
            lastRecv_ = std::chrono::steady_clock::now();
        }

        if (!sendLogon(conn)) {
            std::cerr << "[ERR] Failed to send Logon" << std::endl;
            return;
        }

        std::thread reader([&]{ readerLoop(conn); });
        std::thread timer([&]{ timerLoop(conn); });

        reader.join();
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
        timer.join();

        conn.close();
        std::cout << "[INFO] Disconnected." << std::endl;
    }

private:
    bool sendRaw(Connection& conn, const std::string& raw) {
        if (conn.sendAll(raw.data(), raw.size()) < 0) return false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            lastSend_ = std::chrono::steady_clock::now();
        }
        std::cout << "[SEND] " << util::replaceSOHWithPipe(raw) << std::endl;
        return true;
    }

    uint64_t nextOutgoingSeq() {
        std::lock_guard<std::mutex> lk(mu_);
        return outgoingSeq_++;
    }

    bool sendLogon(Connection& conn) {
        uint64_t seq = nextOutgoingSeq();
        std::string sendingTime = util::now_utc_sending_time();

        // payload: 'A' SOH 49 SOH 56 SOH 34 SOH 52
        std::ostringstream payload;
        payload << 'A' << SOH
                << cfg_.senderCompID << SOH
                << cfg_.targetCompID << SOH
                << seq << SOH
                << sendingTime;
        std::string sigB64 = signer_->signToBase64(payload.str());

        FixMessageBuilder b("FIX.4.4");
        b.set(35, "A");
        b.setInt(34, seq);
        b.set(49, cfg_.senderCompID);
        b.set(52, sendingTime);
        b.set(56, cfg_.targetCompID);
        b.setInt(95, (int)sigB64.size());
        b.set(96, sigB64);
        b.setInt(98, 0);
        b.setInt(108, cfg_.heartBtInt);
        b.set(141, "Y"); // ResetSeqNumFlag
        b.set(553, cfg_.apiKey);
        b.setInt(25035, (cfg_.handling == MessageHandlingMode::UNORDERED) ? 1 : 2);
        if (cfg_.hasResponseMode) b.setInt(25036, cfg_.responseMode);

        std::string raw = b.build();
        {
            std::lock_guard<std::mutex> lk(mu_);
            lastSend_ = std::chrono::steady_clock::now();
        }
        std::cout << "[SEND] " << util::replaceSOHWithPipe(raw) << std::endl;
        return conn.sendAll(raw.data(), raw.size()) >= 0;
    }

    bool sendHeartbeat(Connection& conn, const std::string& testReqID = "") {
        FixMessageBuilder b("FIX.4.4");
        b.set(35, "0");
        b.setInt(34, nextOutgoingSeq());
        b.set(49, cfg_.senderCompID);
        b.set(56, cfg_.targetCompID);
        b.set(52, util::now_utc_sending_time());
        if (!testReqID.empty()) b.set(112, testReqID);
        return sendRaw(conn, b.build());
    }

    bool sendTestRequest(Connection& conn, const std::string& testReqID) {
        FixMessageBuilder b("FIX.4.4");
        b.set(35, "1");
        b.setInt(34, nextOutgoingSeq());
        b.set(49, cfg_.senderCompID);
        b.set(56, cfg_.targetCompID);
        b.set(52, util::now_utc_sending_time());
        b.set(112, testReqID);
        return sendRaw(conn, b.build());
    }

    bool sendLogout(Connection& conn, const std::string& text="") {
        FixMessageBuilder b("FIX.4.4");
        b.set(35, "5");
        b.setInt(34, nextOutgoingSeq());
        b.set(49, cfg_.senderCompID);
        b.set(56, cfg_.targetCompID);
        b.set(52, util::now_utc_sending_time());
        if (!text.empty()) b.set(58, text);
        return sendRaw(conn, b.build());
    }

    void readerLoop(Connection& conn) {
        std::string buf;
        buf.reserve(8*1024);
        std::vector<char> tmp(4096);

        while (true) {
            ssize_t n = conn.recvSome(tmp.data(), tmp.size());
            if (n <= 0) break; // disconnected
            buf.append(tmp.data(), (size_t)n);

            {
                std::lock_guard<std::mutex> lk(mu_);
                lastRecv_ = std::chrono::steady_clock::now();
            }

            // Parse FIX messages
            while (true) {
                // Find 8=
                size_t pos8 = buf.find("8=");
                if (pos8 == std::string::npos) { buf.clear(); break; }
                if (pos8 > 0) buf.erase(0, pos8);
                // find first SOH
                size_t soh1 = buf.find(SOH);
                if (soh1 == std::string::npos) break;
                // find 9= tag end
                size_t start9 = soh1 + 1;
                if (start9 + 2 > buf.size()) break;
                if (buf.compare(start9, 2, "9=") != 0) {
                    buf.erase(0, 2);
                    continue;
                }
                size_t soh2 = buf.find(SOH, start9);
                if (soh2 == std::string::npos) break;
                std::string bodyLenStr = buf.substr(start9 + 2, soh2 - (start9 + 2));
                int bodyLen = std::atoi(bodyLenStr.c_str());
                if (bodyLen <= 0) { buf.erase(0, 2); continue; }
                // Full message = header + bodyLen + "10=NNN<SOH>"
                size_t headerLen = soh2 + 1;
                size_t fullLen = headerLen + (size_t)bodyLen + 7;
                if (buf.size() < fullLen) break; // incomplete
                std::string msg = buf.substr(0, fullLen);
                buf.erase(0, fullLen);

                // Optional checksum verify
                if (msg.size() >= 7) {
                    std::string without10 = msg.substr(0, msg.size() - 7);
                    std::string gotCks = msg.substr(msg.size() - 7 + 3, 3);
                    std::string calc = util::compute_checksum(without10);
                    if (calc != gotCks) {
                        std::cerr << "[WARN] CheckSum mismatch: got=" << gotCks
                                  << " calc=" << calc << std::endl;
                    }
                }

                handleIncoming(msg);
            }
        }

        // Reader exits: mark stop
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
    }

    void handleIncoming(const std::string& raw) {
        auto m = parseFixToMap(raw);
        std::string mt = m[35]; // MsgType
        uint64_t seq = 0;
        if (m.count(34)) seq = (uint64_t)std::strtoull(m[34].c_str(), nullptr, 10);

        {
            std::lock_guard<std::mutex> lk(mu_);
            lastRecv_ = std::chrono::steady_clock::now();
        }

        std::cout << "[RECV] " << util::replaceSOHWithPipe(raw) << std::endl;

        // Basic incoming seq check
        if (seq != 0) {
            if (seq != expectedIncomingSeq_) {
                std::cerr << "[WARN] Incoming MsgSeqNum expected " << expectedIncomingSeq_
                          << " but got " << seq << std::endl;
                expectedIncomingSeq_ = seq + 1; // simple resync
            } else {
                expectedIncomingSeq_++;
            }
        }

        if (mt == "A") { // Logon
            std::cout << "[INFO] Logon accepted." << std::endl;
            std::lock_guard<std::mutex> lk(mu_);
            loggedIn_ = true;
        } else if (mt == "0") { // HeartBeat
            if (m.count(112)) {
                std::lock_guard<std::mutex> lk(mu_);
                if (testPending_ && m[112] == testReqID_) {
                    testPending_ = false;
                    testReqID_.clear();
                }
            }
        } else if (mt == "1") { // TestRequest
            std::string id = m.count(112) ? m[112] : "";
            std::lock_guard<std::mutex> lk(mu_);
            pendingActions_.push_back([this, id](){
                if (currentConn_) sendHeartbeat(*currentConn_, id);
            });
        } else if (mt == "5") { // Logout
            std::cout << "[INFO] Received Logout. Echo and close." << std::endl;
            std::lock_guard<std::mutex> lk(mu_);
            pendingActions_.push_back([this](){
                if (currentConn_) sendLogout(*currentConn_, "Bye");
                std::lock_guard<std::mutex> lk2(mu_);
                stop_ = true;
            });
        } else {
            // Other types...
        }
    }

    void timerLoop(Connection& conn) {
        currentConn_ = &conn;
        auto hb = std::chrono::seconds(cfg_.heartBtInt);
        auto tick = std::chrono::milliseconds(100);
        while (true) {
            {
                std::unique_lock<std::mutex> lk(mu_);
                if (stop_) break;

                // Flush pending actions
                while (!pendingActions_.empty()) {
                    auto fn = pendingActions_.front();
                    pendingActions_.pop_front();
                    lk.unlock();
                    fn();
                    lk.lock();
                }

                auto now = std::chrono::steady_clock::now();
                // 1) If no outbound in HeartBtInt, send HeartBeat
                if (now - lastSend_ >= hb) {
                    lk.unlock();
                    sendHeartbeat(conn);
                    lk.lock();
                }
                // 2) If no inbound in HeartBtInt, send TestRequest; else disconnect after another hb
                if (now - lastRecv_ >= hb) {
                    if (!testPending_) {
                        testPending_ = true;
                        testReqID_ = genTestReqID();
                        testSentAt_ = now;
                        lk.unlock();
                        sendTestRequest(conn, testReqID_);
                        lk.lock();
                    } else {
                        if (now - testSentAt_ >= hb) {
                            std::cerr << "[ERR] No HeartBeat for TestRequest. Reconnecting..." << std::endl;
                            stop_ = true;
                            lk.unlock();
                            conn.close();
                            lk.lock();
                            break;
                        }
                    }
                }
            }
            std::this_thread::sleep_for(tick);
        }
        currentConn_ = nullptr;
    }

    std::string genTestReqID() {
        static std::atomic<uint64_t> c{1};
        auto n = c.fetch_add(1);
        auto ts = util::now_utc_sending_time();
        std::ostringstream oss; oss << "TR-" << ts << "-" << n;
        return oss.str();
    }

private:
    SessionConfig cfg_;
    Ed25519Signer* signer_;

    std::mutex mu_;
    uint64_t outgoingSeq_;
    uint64_t expectedIncomingSeq_;
    std::chrono::steady_clock::time_point lastSend_;
    std::chrono::steady_clock::time_point lastRecv_;
    bool stop_;
    bool loggedIn_;

    bool testPending_;
    std::string testReqID_;
    std::chrono::steady_clock::time_point testSentAt_;

    std::deque<std::function<void()>> pendingActions_;
    Connection* currentConn_;
};

// ============ Command-line and main ============
static bool parseBool(const std::string& s, bool defv) {
    if (s == "1" || s == "true" || s == "TRUE" || s == "on") return true;
    if (s == "0" || s == "false" || s == "FALSE" || s == "off") return false;
    return defv;
}

int main(int argc, char** argv) {
    try {
        // Default config using your inputs
        SessionConfig cfg;
        cfg.apiKey = "CmTgzIwNSsQsjYPBtXQFKzSGFo0uhau6jDvPhPtS7i9SLBKYLstHqhb9QhmIWi4w";
        cfg.privateKeyPath = "/Users/yucai/LOCAL_DATA/CODE/keypair/Private_key.txt";
        cfg.publicKeyPath  = "/Users/yucai/LOCAL_DATA/CODE/keypair/Public_key.txt";
        cfg.heartBtInt = 30;
        cfg.handling = MessageHandlingMode::UNORDERED;
        cfg.useTLS = true;
        cfg.verifyPeer = true;

        // CLI parse
        for (int i = 1; i < argc; ++i) {
            std::string a = argv[i];
            auto next = [&](std::string& out) {
                if (i + 1 >= argc) throw std::runtime_error("Missing value for " + a);
                out = argv[++i];
            };
            if (a == "--host") next(cfg.host);
            else if (a == "--port") next(cfg.port);
            else if (a == "--sender") next(cfg.senderCompID);
            else if (a == "--target") next(cfg.targetCompID);
            else if (a == "--hb") { std::string v; next(v); cfg.heartBtInt = std::atoi(v.c_str()); }
            else if (a == "--tls") { std::string v; next(v); cfg.useTLS = parseBool(v, true); }
            else if (a == "--verify") { std::string v; next(v); cfg.verifyPeer = parseBool(v, true); }
            else if (a == "--handling") { std::string v; next(v); cfg.handling = (std::atoi(v.c_str()) == 2) ? MessageHandlingMode::SEQUENTIAL : MessageHandlingMode::UNORDERED; }
            else if (a == "--resp") { std::string v; next(v); cfg.hasResponseMode = true; cfg.responseMode = std::atoi(v.c_str()); }
            else if (a == "--priv") next(cfg.privateKeyPath);
            else if (a == "--pub") next(cfg.publicKeyPath);
            else if (a == "--apikey") next(cfg.apiKey);
            else {
                std::cerr << "Unknown arg: " << a << std::endl;
            }
        }

        if (cfg.host.empty() || cfg.port.empty() || cfg.senderCompID.empty() || cfg.targetCompID.empty()) {
            std::cerr << "Usage: " << argv[0]
                      << " --host <HOST> --port <PORT> --sender <49> --target <56> "
                      << "[--tls 1] [--verify 1] [--hb 30] [--handling 1|2] [--resp 1|2] "
                      << "[--priv <path>] [--pub <path>] [--apikey <KEY>]" << std::endl;
            std::cerr << "Note: default key paths and API key are set in code as per your inputs." << std::endl;
            return 2;
        }

        // Load keys
        Ed25519Signer signer;
        if (!signer.loadPrivateKeyFromFile(cfg.privateKeyPath)) {
            throw std::runtime_error("Failed to load private key from: " + cfg.privateKeyPath +
                                     " (must be PKCS#8 PEM, '-----BEGIN PRIVATE KEY-----')");
        }
        // Optional: check public key file is readable
        try {
            (void)util::read_file(cfg.publicKeyPath);
        } catch (...) {
            std::cerr << "[WARN] Public key not readable at: " << cfg.publicKeyPath << std::endl;
        }

        // Reconnect loop with backoff
        int attempt = 0;
        int backoffSec = 1;
        const int backoffMax = 30;
        while (true) {
            std::cout << "[INFO] Connecting attempt #" << (attempt + 1) << " ..." << std::endl;
            FixSession session(cfg, &signer);
            session.run(); // Blocks until disconnected
            attempt++;
            std::cout << "[INFO] Reconnecting in " << backoffSec << "s ..." << std::endl;
            std::this_thread::sleep_for(std::chrono::seconds(backoffSec));
            backoffSec = std::min(backoffSec * 2, backoffMax);
        }
    } catch (const std::exception& ex) {
        std::cerr << "Exception: " << ex.what() << std::endl;
        return 1;
    }
    return 0;
}