#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include "parsers/parsers.hpp"
#include "sandbox/sandbox.hpp"

namespace py = pybind11;

namespace {

using namespace pybind11::literals;

py::dict as_dict(const ParsedTraffic& parsed) {
    return py::dict("parser"_a = "native", "packet_count"_a = parsed.packet_count, "captured_bytes"_a = parsed.captured_bytes);
}

py::dict as_dict(const ParsedScan& parsed) {
    py::list hosts;
    for (const ParsedHost& host : parsed.hosts) {
        py::list ports;
        for (const ParsedPort& port : host.ports) {
            ports.append(py::dict("port"_a = port.port, "protocol"_a = port.protocol, "state"_a = port.state, "service"_a = port.service, "product"_a = port.product, "version"_a = port.version));
        }
        hosts.append(py::dict("address"_a = host.address, "status"_a = host.status, "ports"_a = ports));
    }
    return py::dict("parser"_a = "native", "host_count"_a = parsed.hosts.size(), "hosts"_a = hosts);
}

py::dict as_dict(const ParsedLog& parsed) {
    return py::dict(
        "parser"_a = "native",
        "line_count"_a = parsed.line_count,
        "levels"_a = parsed.levels,
        "notable_samples"_a = parsed.notable_samples
    );
}

}

PYBIND11_MODULE(cyber_core, module) {
    py::class_<RlimitSandbox>(module, "RlimitSandbox")
        .def(py::init<>())
        .def("execute", &RlimitSandbox::execute);
    module.def("parse_pcap", [](const std::string& filepath) { return as_dict(parse_pcap(filepath)); });
    module.def("parse_nmap_xml", [](const std::string& xml_text) { return as_dict(parse_nmap_xml(xml_text)); });
    module.def("parse_large_log", [](const std::string& filepath) { return as_dict(parse_large_log(filepath)); });
}
