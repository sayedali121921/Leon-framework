cmake_minimum_required(VERSION 3.15)
project(cyber_core LANGUAGES CXX)

find_package(pybind11 CONFIG REQUIRED)

pybind11_add_module(cyber_core
    bindings.cpp
    sandbox/rlimit_sandbox.cpp
    parsers/pcap_parser.cpp
    parsers/nmap_parser.cpp
    parsers/log_parser.cpp)
target_compile_features(cyber_core PRIVATE cxx_std_17)

install(TARGETS cyber_core DESTINATION .)

