# Third-Party Notices

This inventory records license information available in the repository and in
the installed Python package metadata checked for this checkout. It is not a
substitute for reviewing upstream terms for a release.

## Python dependencies

The license labels below come from installed distribution metadata in the
Python 3.13 virtual environment. Optional dependencies that were not installed
are marked unverified. The `uvicorn[standard]` entry reports the `uvicorn`
distribution; its optional transitive packages are not direct project
dependencies.

| Declared dependency | License in installed metadata |
|---|---|
| fastapi | MIT |
| uvicorn[standard] | BSD-3-Clause |
| pydantic | MIT |
| PyYAML | MIT |
| httpx | BSD-3-Clause |
| click | BSD-3-Clause |
| defusedxml | PSFL |
| psutil | BSD-3-Clause |
| py-cpuinfo | MIT |
| platformdirs | MIT |
| httpx2 (dev) | BSD-3-Clause |
| pytest (dev) | MIT |
| pytest-asyncio (dev) | Apache-2.0 |
| chromadb (rag extra) | UNVERIFIED - check before redistribution; not installed in the inspected environment |
| llama-cpp-python (rag extra) | UNVERIFIED - check before redistribution; not installed in the inspected environment |
| pywebview (ui extra) | UNVERIFIED - check before redistribution; not installed in the inspected environment |
| textual (tui extra) | UNVERIFIED - check before redistribution; not installed in the inspected environment |
| pybind11 (native extra) | UNVERIFIED - check before redistribution; not installed in the inspected environment |

## Curated knowledge sources

The repository's source lock and knowledge documentation identify these
upstream sources. The checked-in archive documentation and source records do
not state a license for each source. Verify the license and redistribution
terms for the exact pinned source revision before redistribution.

| Source | License |
|---|---|
| OWASP Cheat Sheet Series (`CheatSheetSeries`) | UNVERIFIED - check before redistribution |
| HackTricks | UNVERIFIED - check before redistribution |
| PayloadsAllTheThings | UNVERIFIED - check before redistribution |
| ExploitDB | UNVERIFIED - check before redistribution |
| Nuclei Templates | UNVERIFIED - check before redistribution |
| SecLists | UNVERIFIED - check before redistribution |
| CVE List V5 (`cvelistV5`) | UNVERIFIED - check before redistribution |
| CISA KEV data (`kev-data`) | UNVERIFIED - check before redistribution |
| Security Datasets | UNVERIFIED - check before redistribution |
| CTF Wiki English | UNVERIFIED - check before redistribution |
| how2heap | UNVERIFIED - check before redistribution |
| GTFOBins | UNVERIFIED - check before redistribution |
| LOLBAS | UNVERIFIED - check before redistribution |

## Configured model files

The source repositories and license claims below are recorded in the project
README and local model configuration. Review the upstream model card and the
specific quantized artifact's terms before redistribution.

| Configured model | Source recorded in the repository | License recorded in the repository |
|---|---|---|
| Qwen3-4B-Instruct-2507 | `bartowski/Qwen_Qwen3-4B-Instruct-2507-GGUF` | Apache-2.0 is identified by the upstream Qwen model card; exact quantized artifact terms still require review |
| Qwen3-4B-Thinking-2507 | `bartowski/Qwen_Qwen3-4B-Thinking-2507-GGUF` | Apache-2.0 is identified by the upstream Qwen model card; exact quantized artifact terms still require review |
| WhiteRabbitNeo-2.5-Qwen-2.5-Coder-7B | `bartowski/WhiteRabbitNeo-2.5-Qwen-2.5-Coder-7B-GGUF` | The source/model repository reports Apache-2.0; review the quantized repository terms |
| Qwen3-1.7B | `bartowski/Qwen_Qwen3-1.7B-GGUF` | Apache-2.0 is identified by the upstream Qwen model card; exact quantized artifact terms still require review |
| Nomic Embed v1.5 | `nomic-ai/nomic-embed-text-v1.5-GGUF` | Apache-2.0 metadata is reported by the repository; review the exact artifact terms |
| Meta Llama 3.1 8B Instruct abliterated auxiliary file | Exact source repository unresolved in the project | UNVERIFIED - check before redistribution. The base Llama 3.1 family has separate community license terms, but the provenance of this file is unresolved. |

The configured models are downloaded separately and are not included in this
repository. A license label for the base model does not establish rights for a
particular quantization or modified model file.
