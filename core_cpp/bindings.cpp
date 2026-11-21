#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include "sandbox/sandbox.hpp"
#include "parsers/parsers.hpp"

namespace py = pybind11;

PYBIND11_MODULE(cyber_core, module) {
    module.doc() = "Native sandbox and high-throughput defensive data parsers";
    py::class_<RlimitSandbox>(module, "RlimitSandbox")
        .def(py::init<>())
        .def("execute", &RlimitSandbox::execute, py::arg("cmd"), py::arg("timeout"), py::arg("max_mem_mb"));
    module.def("parse_pcap", &parse_pcap, py::arg("filepath"));
    module.def("parse_nmap_xml", &parse_nmap_xml, py::arg("xml_text"));
    module.def("parse_large_log", &parse_large_log, py::arg("filepath"));
}

