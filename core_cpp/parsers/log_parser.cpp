#include "parsers.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <stdexcept>

ParsedLog parse_large_log(const std::string& filepath) {
    std::ifstream input(filepath);
    if (!input) {
        throw std::runtime_error("log file not found");
    }
    ParsedLog parsed{0, {}, {}};
    const std::vector<std::string> levels{"CRITICAL", "ERROR", "WARNING", "WARN", "INFO", "DEBUG"};
    std::string line;
    constexpr std::size_t max_lines = 2'000'000;
    while (std::getline(input, line)) {
        ++parsed.line_count;
        if (parsed.line_count > max_lines) {
            throw std::runtime_error("log exceeds configured maximum line count");
        }
        std::string upper = line;
        std::transform(upper.begin(), upper.end(), upper.begin(), [](unsigned char character) {
            return static_cast<char>(std::toupper(character));
        });
        for (const std::string& level : levels) {
            if (upper.find(level) != std::string::npos) {
                ++parsed.levels[level];
                if ((level == "CRITICAL" || level == "ERROR" || level == "WARNING" || level == "WARN") && parsed.notable_samples.size() < 20) {
                    parsed.notable_samples.push_back(line.substr(0, 1000));
                }
                break;
            }
        }
    }
    if (!input.eof()) {
        throw std::runtime_error("unable to read log file");
    }
    return parsed;
}
