cmake_minimum_required(VERSION 3.15)
project(cyber_core LANGUAGES CXX)

find_package(pybind11 CONFIG REQUIRED)

pybind11_add_module(cyber_core
    bindings.cpp
    sandbox/rlimit_sandbox.cpp
    parsers/pcap_parser.cpp
    parsers/nmap_parser.cpp
    parsers/log_parser.cpp
)
target_compile_features(cyber_core PRIVATE cxx_std_17)

if(DEFINED CMAKE_LIBRARY_OUTPUT_DIRECTORY)
    set_target_properties(cyber_core PROPERTIES LIBRARY_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}")
endif()
if(DEFINED CMAKE_RUNTIME_OUTPUT_DIRECTORY)
    set_target_properties(cyber_core PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}")
endif()
