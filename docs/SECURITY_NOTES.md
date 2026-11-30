# Security notes

## Local inference dependency

`llama-cpp-python==0.3.38` depends on `diskcache`. The pinned `diskcache==5.6.3` is affected by [PYSEC-2026-2447](https://osv.dev/vulnerability/PYSEC-2026-2447) / [CVE-2025-69872](https://nvd.nist.gov/vuln/detail/CVE-2025-69872): its default pickle deserialization can execute code if an attacker can write to a cache directory that the application later reads. The published advisory lists versions through 5.6.3 as affected. At the time of this migration, PyPI lists 5.6.3 as the newest release, so there is no patched version to pin.

The exploit requires write access to the cache directory. Do not place a llama-cpp-python or DiskCache directory in a shared, attacker-writable location. Recheck the advisory and PyPI before releases; update the pin when a fixed release becomes available.

## Model and runtime pins

`framework/config/local.yaml` records SHA256 digests of the GGUFs present in the development model directory. These digests detect changes and incomplete downloads, but they are local-file pins and do not independently prove that a file came from its claimed publisher. Keep the model files in a user-controlled local directory.

The packaged Windows setup pins llama.cpp build `b12644` and llama-swap `v272` by release archive digest. The configured models are Qwen3 and WhiteRabbitNeo Qwen2.5 Coder; Qwen3.5 is not in the pinned roster. Adding a newer architecture requires validating that exact model with a newer pinned llama.cpp build before changing the runtime pin.
