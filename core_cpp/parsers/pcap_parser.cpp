#include "parsers.hpp"

#include <array>
#include <cstdint>
#include <fstream>
#include <stdexcept>

namespace {

std::uint32_t read_u32(const std::array<unsigned char, 4>& bytes, bool little_endian) {
    if (little_endian) {
        return static_cast<std::uint32_t>(bytes[0]) |
            (static_cast<std::uint32_t>(bytes[1]) << 8) |
            (static_cast<std::uint32_t>(bytes[2]) << 16) |
            (static_cast<std::uint32_t>(bytes[3]) << 24);
    }
    return static_cast<std::uint32_t>(bytes[3]) |
        (static_cast<std::uint32_t>(bytes[2]) << 8) |
        (static_cast<std::uint32_t>(bytes[1]) << 16) |
        (static_cast<std::uint32_t>(bytes[0]) << 24);
}

}

ParsedTraffic parse_pcap(const std::string& filepath) {
    std::ifstream input(filepath, std::ios::binary);
    if (!input) {
        throw std::runtime_error("pcap file not found");
    }
    std::array<unsigned char, 24> header{};
    input.read(reinterpret_cast<char*>(header.data()), static_cast<std::streamsize>(header.size()));
    if (input.gcount() != static_cast<std::streamsize>(header.size())) {
        throw std::runtime_error("invalid PCAP header");
    }
    const bool little_endian =
        (header[0] == 0xd4 && header[1] == 0xc3 && header[2] == 0xb2 && header[3] == 0xa1) ||
        (header[0] == 0x4d && header[1] == 0x3c && header[2] == 0xb2 && header[3] == 0xa1);
    const bool big_endian =
        (header[0] == 0xa1 && header[1] == 0xb2 && header[2] == 0xc3 && header[3] == 0xd4) ||
        (header[0] == 0xa1 && header[1] == 0xb2 && header[2] == 0x3c && header[3] == 0x4d);
    if (!little_endian && !big_endian) {
        throw std::runtime_error("unsupported or invalid PCAP header");
    }

    ParsedTraffic parsed{0, 0};
    constexpr std::size_t max_packets = 5'000'000;
    std::array<unsigned char, 16> record{};
    while (true) {
        input.read(reinterpret_cast<char*>(record.data()), static_cast<std::streamsize>(record.size()));
        if (input.gcount() == 0 && input.eof()) {
            break;
        }
        if (input.gcount() != static_cast<std::streamsize>(record.size())) {
            throw std::runtime_error("truncated PCAP packet header");
        }
        std::array<unsigned char, 4> length_bytes{record[8], record[9], record[10], record[11]};
        const std::uint32_t included_length = read_u32(length_bytes, little_endian);
        input.seekg(static_cast<std::streamoff>(included_length), std::ios::cur);
        if (!input) {
            throw std::runtime_error("truncated PCAP packet payload");
        }
        ++parsed.packet_count;
        parsed.captured_bytes += included_length;
        if (parsed.packet_count > max_packets) {
            throw std::runtime_error("pcap exceeds configured maximum packet count");
        }
    }
    return parsed;
}
