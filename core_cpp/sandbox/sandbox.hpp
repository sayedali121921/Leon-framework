#pragma once

#include <string>
#include <vector>

class ToolSandbox {
public:
    virtual ~ToolSandbox() = default;
    virtual std::string execute(
        const std::vector<std::string>& cmd,
        int timeout_sec,
        long max_mem_mb,
        const std::string& input_data = ""
    ) = 0;
};

class RlimitSandbox final : public ToolSandbox {
public:
    std::string execute(
        const std::vector<std::string>& cmd,
        int timeout_sec,
        long max_mem_mb,
        const std::string& input_data = ""
    ) override;
};
