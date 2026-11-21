#pragma once

#include <string>
#include <pybind11/pybind11.h>

namespace py = pybind11;

py::dict parse_pcap(const std::string& filepath);
py::dict parse_nmap_xml(const std::string& xml_text);
py::dict parse_large_log(const std::string& filepath);

