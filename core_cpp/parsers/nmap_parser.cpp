#include "parsers.hpp"

#include <regex>

py::dict parse_nmap_xml(const std::string& xml_text) {
    py::list hosts;
    const std::regex host_re(R"rx(<host[\s\S]*?</host>)rx", std::regex::icase);
    const std::regex address_re(R"rx(address[^>]*addr="([^"]+)")rx", std::regex::icase);
    const std::regex port_re(R"rx(<port[^>]*protocol="([^"]+)"[^>]*portid="([0-9]+)"[\s\S]*?<state[^>]*state="([^"]+)"[\s\S]*?(?:<service[^>]*name="([^"]+)")?)rx", std::regex::icase);
    for (auto it = std::sregex_iterator(xml_text.begin(), xml_text.end(), host_re); it != std::sregex_iterator(); ++it) {
        const auto host_text = it->str();
        py::dict host; py::list ports;
        std::smatch address;
        host["address"] = std::regex_search(host_text, address, address_re) ? py::str(address[1].str()) : py::none();
        host["status"] = "unknown";
        for (auto port = std::sregex_iterator(host_text.begin(), host_text.end(), port_re); port != std::sregex_iterator(); ++port) {
            py::dict item;
            item["protocol"] = (*port)[1].str(); item["port"] = std::stoi((*port)[2].str());
            item["state"] = (*port)[3].str(); item["service"] = (*port)[4].matched ? (*port)[4].str() : "unknown";
            ports.append(item);
        }
        host["ports"] = ports; hosts.append(host);
    }
    py::dict output;
    output["parser"] = "native"; output["host_count"] = py::len(hosts); output["hosts"] = hosts;
    return output;
}
