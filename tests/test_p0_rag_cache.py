"""Scoped retrieval cache must follow nested snapshot metadata."""

import pytest

from framework.adapters import InMemoryRAG, ScopedRAG, StaticBackend
from framework.agents import create_role_agent


class CountingSource(InMemoryRAG):
    def __init__(self):
        super().__init__(["snapshot old"], version="v1")
        self.collection = "collection-a"
        self.calls = 0
        self.reverse_metadata = False

    def query(self, text, k=5):
        self.calls += 1
        return super().query(text, k)

    def snapshot_info(self):
        info = {**super().snapshot_info(), "collection": self.collection}
        return dict(reversed(list(info.items()))) if self.reverse_metadata else info


@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize("changed_field", ["version", "collection"])
def test_child_snapshot_change_invalidates_parent_cache(nested, changed_field):
    source = CountingSource()
    rag = ScopedRAG({"child": source})
    if nested:
        rag = ScopedRAG({"nested": rag})
    agent = create_role_agent("general", StaticBackend("answer"), rag=rag)

    assert agent._retrieve_rag_documents("snapshot") == (["snapshot old"], False)
    assert agent._retrieve_rag_documents("snapshot") == (["snapshot old"], True)
    assert source.calls == 1

    setattr(source, changed_field, "changed")
    source.documents = ["snapshot new"]
    assert agent._retrieve_rag_documents("snapshot") == (["snapshot new"], False)
    assert agent._retrieve_rag_documents("snapshot") == (["snapshot new"], True)
    assert source.calls == 2


def test_unchanged_snapshot_metadata_order_preserves_cache_hit():
    source = CountingSource()
    agent = create_role_agent("general", StaticBackend("answer"), rag=ScopedRAG({"child": source}))
    agent._retrieve_rag_documents("snapshot")
    source.reverse_metadata = True
    assert agent._retrieve_rag_documents("snapshot") == (["snapshot old"], True)
    assert source.calls == 1
