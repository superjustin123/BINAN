cmake_minimum_required(VERSION 3.10)
project(binance_price)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# 添加源码
add_executable(binance_price binance_price.cpp)

# 查找并链接 curl
find_package(CURL REQUIRED)
target_link_libraries(binance_price PRIVATE CURL::libcurl)

# 若使用 <filesystem>，需链接 stdc++fs（部分老版本 gcc 下）
if (CMAKE_COMPILER_IS_GNUCXX)
    if (CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9.0)
        target_link_libraries(binance_price PRIVATE stdc++fs)
    endif()
endif()
