#include "parsers.hpp"

#include <regex>
#include <stdexcept>

namespace {

std::string attribute(const std::string& element, const std::string& name, const std::string& fallback = "") {
    const std::regex expression(name + R"(\s*=\s*\"([^\"]*)\")");
    std::smatch match;
    return std::regex_search(element, match, expression) ? match[1].str() : fallback;
}

}

ParsedScan parse_nmap_xml(const std::string& xml_text) {
    if (xml_text.find("<nmaprun") == std::string::npos) {
        throw std::runtime_error("invalid nmap XML: missing nmaprun root");
    }
    ParsedScan parsed;
    const std::regex host_expression(R"(<host\b[\s\S]*?</host>)");
    const std::regex address_expression(R"(<address\b[^>]*>)");
    const std::regex status_expression(R"(<status\b[^>]*>)");
    const std::regex port_expression(R"(<port\b[^>]*>([\s\S]*?)</port>)");
    const std::regex state_expression(R"(<state\b[^>]*>)");
    const std::regex service_expression(R"(<service\b[^>]*>)");

    for (std::sregex_iterator host_it(xml_text.begin(), xml_text.end(), host_expression), end; host_it != end; ++host_it) {
        const std::string host_xml = host_it->str();
        ParsedHost host{"", "unknown", {}};
        std::smatch element;
        if (std::regex_search(host_xml, element, address_expression)) {
            host.address = attribute(element.str(), "addr");
        }
        if (std::regex_search(host_xml, element, status_expression)) {
            host.status = attribute(element.str(), "state", "unknown");
        }
        for (std::sregex_iterator port_it(host_xml.begin(), host_xml.end(), port_expression); port_it != end; ++port_it) {
            const std::string port_element = port_it->str();
            const std::string port_body = (*port_it)[1].str();
            const std::string port_text = attribute(port_element, "portid");
            try {
                ParsedPort port{std::stoi(port_text), attribute(port_element, "protocol", "tcp"), "unknown", "unknown"};
                if (std::regex_search(port_body, element, state_expression)) {
                    port.state = attribute(element.str(), "state", "unknown");
                }
                if (std::regex_search(port_body, element, service_expression)) {
                    port.service = attribute(element.str(), "name", "unknown");
                    port.product = attribute(element.str(), "product");
                    port.version = attribute(element.str(), "version");
                }
                host.ports.push_back(std::move(port));
            } catch (const std::exception&) {
                throw std::runtime_error("invalid nmap port element");
            }
        }
        parsed.hosts.push_back(std::move(host));
    }
    return parsed;
}
