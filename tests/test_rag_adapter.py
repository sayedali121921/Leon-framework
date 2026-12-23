import unittest
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from framework.adapters import InMemoryRAG
from framework.adapters.rag_adapter import ChromaRAG, RAGError, UnavailableRAG
from framework.knowledge.archive_adapter import validate_source_citations


class InMemoryRAGTests(unittest.TestCase):
    def test_ranks_matching_documents_first_and_reports_snapshot_version(self) -> None:
        rag = InMemoryRAG(["MITRE T1059 command shell", "CVE sample"], version="fixture-v1")

        self.assertEqual(rag.query("MITRE shell")[0], "MITRE T1059 command shell")
        self.assertEqual(rag.snapshot_info()["version"], "fixture-v1")
        self.assertEqual(rag.snapshot_info()["record_count"], 2)

    def test_unavailable_rag_uses_hash_only_after_explicit_mode_is_set(self) -> None:
        source = InMemoryRAG(["fixture result"])
        rag = UnavailableRAG("fixture", "native embedding is unavailable", hash_fallback=lambda: source)
        with patch.dict("os.environ", {"CYBER_AGENT_EMBEDDING_MODE": ""}):
            with self.assertRaises(RAGError):
                rag.query("fixture")
        with patch.dict("os.environ", {"CYBER_AGENT_EMBEDDING_MODE": "hash"}):
            self.assertEqual(rag.query("fixture"), ["fixture result"])
            self.assertTrue(rag.snapshot_info()["version"])

    def test_explicit_hash_mode_does_not_fall_through_to_nomic(self) -> None:
        nomic = InMemoryRAG(["nomic result"])
        rag = UnavailableRAG(
            "fixture", "native embedding is unavailable",
            nomic_fallback=lambda: nomic,
        )
        with patch.dict("os.environ", {"CYBER_AGENT_EMBEDDING_MODE": "hash"}):
            with self.assertRaisesRegex(RAGError, "hash embedding fallback is unavailable"):
                rag.query("fixture")

        self.assertIsNone(rag._nomic_source)

    def test_concurrent_first_query_creates_one_fallback_source(self) -> None:
        factory_started = threading.Event()
        release_factory = threading.Event()
        calls = 0
        call_lock = threading.Lock()

        def create_source():
            nonlocal calls
            with call_lock:
                calls += 1
                first_call = calls == 1
            if first_call:
                factory_started.set()
                release_factory.wait(timeout=2)
            return InMemoryRAG(["fixture result"])

        rag = UnavailableRAG("fixture", "native embedding is unavailable", hash_fallback=create_source)
        with patch.dict("os.environ", {"CYBER_AGENT_EMBEDDING_MODE": "hash"}):
            with ThreadPoolExecutor(max_workers=2) as pool:
                first = pool.submit(rag.query, "fixture")
                self.assertTrue(factory_started.wait(timeout=2))
                second = pool.submit(rag.query, "fixture")
                time.sleep(0.05)
                release_factory.set()
                self.assertEqual(first.result(timeout=2), ["fixture result"])
                self.assertEqual(second.result(timeout=2), ["fixture result"])

        self.assertEqual(calls, 1)


class ChromaRAGIdentifierTests(unittest.TestCase):
    def test_vector_ranked_semantic_result_survives_without_literal_word_overlap(self) -> None:
        semantic_result = "Kerberos tickets can enable movement across Windows hosts."

        class Collection:
            def get(self, **kwargs):
                return {"documents": [], "metadatas": [], "ids": []}

            def query(self, **kwargs):
                return {
                    "documents": [[semantic_result]],
                    "metadatas": [[None]],
                    "ids": [["kerberos-lateral-movement"]],
                }

        class Embedding:
            def embed_queries(self, queries):
                return [[0.1, 0.2]]

        rag = ChromaRAG.__new__(ChromaRAG)
        rag.collection = Collection()
        rag.embedding = Embedding()

        self.assertEqual(rag.query("Locate lateral traversal options"), [semantic_result])

    def test_exact_cve_identifier_is_resolved_without_vector_search(self) -> None:
        class Collection:
            def get(self, ids, include):
                self.requested = ids
                return {"documents": ["CISA KEV CVE-2021-44228 Apache Log4j2"]}

            def query(self, **kwargs):
                raise AssertionError("exact CVE lookup should not run vector search")

        rag = ChromaRAG.__new__(ChromaRAG)
        rag.collection = Collection()

        self.assertEqual(
            rag.query("Find CVE-2021-44228 and its remediation", k=5),
            ["CISA KEV CVE-2021-44228 Apache Log4j2"],
        )
        self.assertEqual(rag.collection.requested, ["CVE-2021-44228"])

    def test_legacy_cve_and_attack_records_receive_snapshot_citations(self) -> None:
        fixtures = (
            (
                "cve_db", "CVE-2021-44228", "cisa-kev-2026-12-01",
                "CISA KEV", "cisa-kev", {"cve": "CVE-2021-44228", "source": "CISA KEV"},
            ),
            (
                "mitre_attack", "T1059.004", "mitre-attack-20.1-with-analytics",
                "MITRE ATT&CK Enterprise",
                "mitre-att-ck-enterprise",
                {"external_id": "T1059.004", "source": "MITRE ATT&CK Enterprise", "version": "20.1"},
            ),
        )
        for collection_name, identifier, snapshot_version, source, source_token, metadata in fixtures:
            with self.subTest(collection=collection_name):
                expected_citation = (
                    f"[snapshot-source:{collection_name}:{source_token}"
                    f"#{identifier}@{snapshot_version}]"
                )

                class Collection:
                    def get(self, ids, include):
                        self.include = include
                        return {"documents": [f"{source} record {identifier}"], "metadatas": [metadata]}

                    def query(self, **kwargs):
                        raise AssertionError("an exact identifier should not use vector search")

                rag = ChromaRAG.__new__(ChromaRAG)
                rag.collection = Collection()
                rag.collection_name = collection_name
                rag._active_manifest = {"version": snapshot_version}

                documents = rag.query(f"Explain {identifier}")

                self.assertIn("metadatas", rag.collection.include)
                self.assertIn(expected_citation, documents[0])
                self.assertEqual(
                    validate_source_citations(expected_citation, documents)["status"],
                    "valid",
                )

    def test_legacy_source_without_external_id_uses_its_stable_snapshot_record_id(self) -> None:
        citation = "[snapshot-source:cve_db:microsoft-security-blog#record-17@cve-snapshot-v3]"

        class Collection:
            def get(self, ids, include):
                return {
                    "ids": ["record-17"],
                    "documents": ["Microsoft Security Blog advisory without a CVE field"],
                    "metadatas": [{"source": "Microsoft Security Blog"}],
                }

            def query(self, **kwargs):
                raise AssertionError("an exact identifier should not use vector search")

        rag = ChromaRAG.__new__(ChromaRAG)
        rag.collection = Collection()
        rag.collection_name = "cve_db"
        rag._active_manifest = {"version": "cve-snapshot-v3"}

        documents = rag.query("Find CVE-2025-12345 context")

        self.assertIn(citation, documents[0])
        self.assertEqual(validate_source_citations(citation, documents)["status"], "valid")

    def test_kev_record_marks_primary_membership_separately_from_cross_references(self) -> None:
        record = (
            "CISA Known Exploited Vulnerability: CVE-2025-49706 Vendor/project: Microsoft "
            "Description: This issue has patch bypass CVE-2025-53771."
        )

        class Collection:
            def get(self, ids=None, include=None):
                return {"documents": [record]}

            def query(self, **kwargs):
                raise AssertionError("exact CVE lookup should not run vector search")

        rag = ChromaRAG.__new__(ChromaRAG)
        rag.collection = Collection()

        result = rag.query("Find CVE-2025-49706 in the CISA KEV catalog", k=1)[0]

        self.assertTrue(result.startswith("CISA Known Exploited Vulnerability: CVE-2025-49706"))
        self.assertIn("confirms KEV membership for CVE-2025-49706 only", result)
        self.assertIn("other CVE IDs mentioned in its fields are cross-references", result)
        self.assertIn("CVE-2025-53771", result)

    def test_technique_query_filters_detection_strategies_and_checks_five_candidates(self) -> None:
        technique = "Type: attack-pattern; Name: PowerShell; ID: T1059.001; Description: PowerShell execution."
        analytic = "Type: x-mitre-analytic; Name: Analytic; ID: AN0001; Detection analytic: PowerShell execution."

        class Collection:
            def get(self, ids=None, include=None, where=None, where_document=None):
                if where and "alias" in where:
                    return {"documents": []}
                self.related_filter = (where, where_document)
                return {"documents": [analytic]}

            def query(self, **kwargs):
                self.options = getattr(self, "options", [])
                self.options.append(kwargs)
                if kwargs["where"] == {"record_type": "attack-pattern"}:
                    return {"documents": [["Type: attack-pattern; Name: unrelated; ID: T1000;", technique]]}
                return {"documents": [[analytic]]}

        class Embedding:
            def embed_queries(self, queries):
                self.queries = getattr(self, "queries", []) + queries
                return [[0.0]]

        rag = ChromaRAG.__new__(ChromaRAG)
        rag.embedding = Embedding()
        rag.collection = Collection()

        documents = rag.query(
            "For the ATT&CK technique, give the exact name for PowerShell execution and its detection guidance.",
            k=5,
        )

        self.assertEqual(documents, [technique, analytic])
        self.assertEqual(rag.embedding.queries, ["PowerShell execution"])
        self.assertEqual(
            [call["where"] for call in rag.collection.options],
            [{"record_type": "attack-pattern"}],
        )
        self.assertEqual([call["n_results"] for call in rag.collection.options], [5])
        self.assertEqual(
            rag.collection.related_filter,
            ({"record_type": "x-mitre-analytic"}, {"$contains": "Related ATT&CK techniques: T1059.001"}),
        )

    def test_exact_technique_id_can_include_linked_detection_analytics(self) -> None:
        technique = "Type: attack-pattern; Name: Network Service Discovery; ID: T1046"
        analytic = "Type: x-mitre-analytic; Name: Analytic 1058; ID: AN1058; Related ATT&CK techniques: T1046"

        class Collection:
            def get(self, ids=None, include=None, where=None, where_document=None):
                if ids:
                    return {"documents": [technique]}
                self.related_filter = (where, where_document)
                return {"documents": [analytic]}

        rag = ChromaRAG.__new__(ChromaRAG)
        rag.collection = Collection()

        self.assertEqual(rag.query("For ATT&CK technique T1046, give detection analytics.", k=5), [technique, analytic])
        self.assertEqual(
            rag.collection.related_filter,
            ({"record_type": "x-mitre-analytic"}, {"$contains": "Related ATT&CK techniques: T1046"}),
        )

    def test_curated_camel_case_alias_is_resolved_before_vector_search(self) -> None:
        advisory = "Alias: ToolShell; CVE-2025-49704 and CVE-2025-49706"
        kev = "CISA Known Exploited Vulnerability: CVE-2025-49704"

        class Collection:
            def get(self, ids=None, include=None, where=None, where_document=None):
                self.where_filters = getattr(self, "where_filters", []) + [where]
                if where == {"alias": "ToolShell"}:
                    return {"documents": [advisory], "metadatas": [{"related_cves": "CVE-2025-49704,CVE-2025-53770"}]}
                if ids:
                    self.related_ids = ids
                    return {"documents": [kev]}
                return {"documents": []}

            def query(self, **kwargs):
                raise AssertionError("curated alias lookup should not need vector search")

        rag = ChromaRAG.__new__(ChromaRAG)
        rag.collection = Collection()

        self.assertEqual(rag.query("Which CVEs are part of SharePoint ToolShell?", k=5), [advisory, kev])
        self.assertIn({"alias": "ToolShell"}, rag.collection.where_filters)
        self.assertEqual(rag.collection.related_ids, ["CVE-2025-49704", "CVE-2025-53770"])

    def test_multiple_exact_ids_and_alias_context_are_combined(self) -> None:
        kev_records = {
            "CVE-2025-49704": "CISA KEV CVE-2025-49704",
            "CVE-2025-49706": "CISA KEV CVE-2025-49706",
            "CVE-2025-53770": "CISA KEV CVE-2025-53770",
        }
        advisory = "ToolShell advisory links CVE-2025-49704, CVE-2025-49706, CVE-2025-53770, CVE-2025-53771"

        class Collection:
            def get(self, ids=None, include=None, where=None, where_document=None):
                self.alias_filters = getattr(self, "alias_filters", []) + [where]
                if where == {"alias": "ToolShell"}:
                    return {
                        "documents": [advisory],
                        "metadatas": [{"related_cves": ",".join((*kev_records, "CVE-2025-53771"))}],
                    }
                if ids:
                    self.id_lookups = getattr(self, "id_lookups", []) + [ids]
                    return {"documents": [kev_records[item] for item in ids if item in kev_records]}
                return {"documents": []}

            def query(self, **kwargs):
                raise AssertionError("exact IDs and alias should not need vector search")

        rag = ChromaRAG.__new__(ChromaRAG)
        rag.collection = Collection()

        documents = rag.query(
            "Classify CVE-2025-49704, CVE-2025-49706, CVE-2025-53770 and CVE-2025-53771 in ToolShell.",
            k=5,
        )

        self.assertEqual(documents, [*kev_records.values(), advisory])
        self.assertEqual(rag.collection.id_lookups[:3], [[item] for item in kev_records])
        self.assertIn({"alias": "ToolShell"}, rag.collection.alias_filters)


if __name__ == "__main__":
    unittest.main()
