#include <iostream>
#include <string>
#include <vector>
#include <curl/curl.h>
#include <nlohmann/json.hpp>

// libcurl 回调函数
size_t WriteCallback(void* contents, size_t size, size_t nmemb, void* userp) {
    ((std::string*)userp)->append((char*)contents, size * nmemb);
    return size * nmemb;
}

// 发起 GET 请求
bool http_get(const std::string& url, std::string& response) {
    CURL* curl = curl_easy_init();
    if (!curl) return false;
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    CURLcode res = curl_easy_perform(curl);
    curl_easy_cleanup(curl);
    return res == CURLE_OK;
}

// 获取深度信息
bool get_depth(const std::string& symbol, int limit = 100) {
    std::string url = "https://api.binance.com/api/v3/depth?symbol=" + symbol + "&limit=" + std::to_string(limit);
    std::string response;
    if (!http_get(url, response)) {
        std::cerr << "Failed to get depth." << std::endl;
        return false;
    }
    try {
        auto json = nlohmann::json::parse(response);
        std::cout << "lastUpdateId: " << json["lastUpdateId"] << std::endl;
        std::cout << "bids (price, qty):" << std::endl;
        for (auto& bid : json["bids"]) {
            std::cout << "  " << bid[0] << "  " << bid[1] << std::endl;
        }
        std::cout << "asks (price, qty):" << std::endl;
        for (auto& ask : json["asks"]) {
            std::cout << "  " << ask[0] << "  " << ask[1] << std::endl;
        }
    } catch (std::exception& e) {
        std::cerr << "JSON parse error: " << e.what() << std::endl;
        return false;
    }
    return true;
}

// 获取近期成交
bool get_trades(const std::string& symbol, int limit = 10) {
    std::string url = "https://api.binance.com/api/v3/trades?symbol=" + symbol + "&limit=" + std::to_string(limit);
    std::string response;
    if (!http_get(url, response)) {
        std::cerr << "Failed to get trades." << std::endl;
        return false;
    }
    try {
        auto json = nlohmann::json::parse(response);
        std::cout << "Recent trades (id, price, qty, time):" << std::endl;
        for (auto& trade : json) {
            std::cout << "  " << trade["id"] << "  "
                      << trade["price"] << "  "
                      << trade["qty"] << "  "
                      << trade["time"] << std::endl;
        }
    } catch (std::exception& e) {
        std::cerr << "JSON parse error: " << e.what() << std::endl;
        return false;
    }
    return true;
}

// 获取历史成交
bool get_historical_trades(const std::string& symbol, int limit = 10, long fromId = -1) {
    std::string url = "https://api.binance.com/api/v3/historicalTrades?symbol=" + symbol + "&limit=" + std::to_string(limit);
    if (fromId >= 0) {
        url += "&fromId=" + std::to_string(fromId);
    }
    std::string response;

    // historicalTrades 需要 API KEY（随便填即可），否则403
    CURL* curl = curl_easy_init();
    if (!curl) return false;
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "X-MBX-APIKEY: test");
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    CURLcode res = curl_easy_perform(curl);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK) {
        std::cerr << "Failed to get historical trades." << std::endl;
        return false;
    }
    try {
        auto json = nlohmann::json::parse(response);
        std::cout << "Historical trades (id, price, qty, time):" << std::endl;
        for (auto& trade : json) {
            std::cout << "  " << trade["id"] << "  "
                      << trade["price"] << "  "
                      << trade["qty"] << "  "
                      << trade["time"] << std::endl;
        }
    } catch (std::exception& e) {
        std::cerr << "JSON parse error: " << e.what() << std::endl;
        return false;
    }
    return true;
}

// 主程序
int main() {
    std::string symbol = "BTCUSDT";
    int limit = 5;

    std::cout << "=== 深度信息 ===" << std::endl;
    get_depth(symbol, limit);

    std::cout << "\n=== 近期成交 ===" << std::endl;
    get_trades(symbol, limit);

    std::cout << "\n=== 历史成交 ===" << std::endl;
    get_historical_trades(symbol, limit);

    return 0;
}