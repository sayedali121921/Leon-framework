"""Lightweight local Streamlit interface; never exposes a network listener itself."""

from pathlib import Path


def main() -> None:
    try:
        import streamlit as st
    except ImportError as exc:
        raise RuntimeError("UI support requires `pip install .[ui]") from exc

    from framework.bootstrap import build_orchestrator
    from framework.config import load_config
    from framework.orchestrator import EventLogger

    @st.cache_resource
    def runtime():
        config = load_config(Path(__file__).parents[1] / "framework" / "config", "local")
        logger = EventLogger(config.data_dir / "eval_logs.db")
        return config, logger, build_orchestrator(config, logger)

    config, _, orchestrator = runtime()
    st.title("Cyber-Agent Framework")
    st.caption("Local defensive analysis. Every decision is written to the audit event store.")
    choice = st.selectbox("Specialist", ["automatic", *sorted(name for name in orchestrator.agents if name != "general")])
    task = st.text_area("Task", placeholder="Paste scan output, a log question, or code to review.")
    if st.button("Run analysis", disabled=not task.strip()):
        with st.spinner("Running the controlled pipeline..."):
            result = orchestrator.dispatch_auto(task) if choice == "automatic" else orchestrator.dispatch(task, choice)
        st.subheader(f"{result.get('agent', result.get('routed_to', 'general'))}: {result['status']}")
        if "confidence" in result:
            st.caption(f"Routing confidence: {result['confidence']:.0%}")
        if result.get("rag_snapshot"):
            st.caption(f"RAG snapshot: {result['rag_snapshot'].get('version', 'unversioned')}")
        st.code(result.get("response", result.get("error", "")))
    st.caption(f"Sandbox backend: {config.sandbox}; API is intentionally private-interface only.")


if __name__ == "__main__":
    main()

