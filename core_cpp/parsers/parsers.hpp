#pragma once

#include <cstddef>
#include <map>
#include <string>
#include <vector>

struct ParsedPort {
    int port;
    std::string protocol;
    std::string state;
    std::string service;
    std::string product = "";
    std::string version = "";
};

struct ParsedHost {
    std::string address;
    std::string status;
    std::vector<ParsedPort> ports;
};

struct ParsedScan {
    std::vector<ParsedHost> hosts;
};

struct ParsedTraffic {
    std::size_t packet_count;
    std::size_t captured_bytes;
};

struct ParsedLog {
    std::size_t line_count;
    std::map<std::string, std::size_t> levels;
    std::vector<std::string> notable_samples;
};

ParsedTraffic parse_pcap(const std::string& filepath);
ParsedScan parse_nmap_xml(const std::string& xml_text);
ParsedLog parse_large_log(const std::string& filepath);
