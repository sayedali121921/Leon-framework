#include "parsers.hpp"

#include <cstdint>
#include <fstream>
#include <stdexcept>

py::dict parse_pcap(const std::string& filepath) {
    std::ifstream input(filepath, std::ios::binary);
    if (!input) throw std::runtime_error("unable to open PCAP file");
    char global_header[24];
    input.read(global_header, sizeof(global_header));
    if (input.gcount() != sizeof(global_header)) throw std::runtime_error("invalid PCAP global header");
    std::uint64_t packets = 0, bytes = 0;
    while (true) {
        std::uint32_t record_header[4];
        input.read(reinterpret_cast<char*>(record_header), sizeof(record_header));
        if (input.eof()) break;
        if (!input) throw std::runtime_error("truncated PCAP record header");
        const auto included_length = record_header[2];
        input.seekg(included_length, std::ios::cur);
        if (!input) throw std::runtime_error("truncated PCAP payload");
        ++packets; bytes += included_length;
    }
    py::dict output;
    output["parser"] = "native";
    output["packet_count"] = packets;
    output["captured_bytes"] = bytes;
    return output;
}

