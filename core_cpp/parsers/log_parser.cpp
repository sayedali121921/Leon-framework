#include "parsers.hpp"

#include <fstream>
#include <map>

py::dict parse_large_log(const std::string& filepath) {
    std::ifstream input(filepath);
    if (!input) throw std::runtime_error("unable to open log file");
    std::string line;
    std::uint64_t lines = 0;
    std::map<std::string, std::uint64_t> levels;
    py::list samples;
    while (std::getline(input, line)) {
        ++lines;
        for (const auto* level : {"CRITICAL", "ERROR", "WARNING", "WARN", "INFO", "DEBUG"}) {
            if (line.find(level) != std::string::npos) {
                ++levels[level];
                if ((std::string(level) == "CRITICAL" || std::string(level) == "ERROR" || std::string(level) == "WARNING" || std::string(level) == "WARN") && py::len(samples) < 20)
                    samples.append(line.substr(0, 1000));
                break;
            }
        }
    }
    py::dict output, level_output;
    for (const auto& [level, count] : levels) level_output[level.c_str()] = count;
    output["parser"] = "native"; output["line_count"] = lines; output["levels"] = level_output; output["notable_samples"] = samples;
    return output;
}

