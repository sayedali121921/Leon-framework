"""Lightweight local Streamlit interface; never exposes a network listener itself."""

from pathlib import Path


def main() -> None:
    try:
        import streamlit as st
    except ImportError as exc:
        raise RuntimeError("UI support requires `pip install .[ui]`") from exc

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
    pipeline_choices = [f"pipeline: {name}" for name in sorted(config.pipelines)]
    choice = st.selectbox("Workflow", ["automatic", *sorted(name for name in orchestrator.agents if name != "general"), *pipeline_choices])
    configured_agent = orchestrator.agents.get(choice)
    model_alias = None
    rag_choice = "configured"
    if configured_agent:
        configured_model = config.agents[choice].model
        model_alias = st.selectbox(
            "Model",
            sorted(config.models),
            index=sorted(config.models).index(configured_model),
        )
        rag_choice = st.selectbox(
            "RAG source",
            ["configured", "none", *sorted(config.rag_sources)],
            help="Configured preserves the selected specialist's configured local snapshot.",
        )
        st.caption("Tool access is limited by the agent's configured grants. Selection here can only remove grants for this run.")
        selected_tools = tuple(
            tool for tool in configured_agent.allowed_tools
            if st.checkbox(tool, value=True, key=f"tool_{choice}_{tool}")
        )
    else:
        selected_tools = ()
    task = st.text_area("Task", placeholder="Paste scan output, a log question, or code to review.")
    if st.button("Run analysis", disabled=not task.strip()):
        with st.spinner("Running the controlled pipeline..."):
            if choice == "automatic":
                result = orchestrator.dispatch_auto(task)
            elif choice.startswith("pipeline: "):
                pipeline_name = choice.removeprefix("pipeline: ")
                steps = orchestrator.pipeline(task, config.pipelines[pipeline_name])
                result = {**steps[-1], "pipeline": pipeline_name, "steps": steps}
            else:
                from framework.adapters import ChromaRAG, OllamaBackend, RAGError

                selected_rag = configured_agent.rag
                if rag_choice == "none":
                    selected_rag = None
                elif rag_choice != "configured":
                    source = config.rag_sources[rag_choice]
                    try:
                        selected_rag = ChromaRAG(source.collection, source.path)
                    except RAGError as exc:
                        st.error(f"Selected local RAG snapshot is unavailable: {exc}")
                        return
                selected_model = configured_agent.model if model_alias == config.agents[choice].model else OllamaBackend(config.models[model_alias])
                selected_agent = type(configured_agent)(
                    name=configured_agent.name,
                    role_prompt=configured_agent.role_prompt,
                    model=selected_model,
                    rag=selected_rag,
                    sandbox=configured_agent.sandbox,
                    allowed_tools=selected_tools,
                    tool_dispatcher=configured_agent.tool_dispatcher,
                    logger=configured_agent.logger,
                )
                result = selected_agent.run(task)
        st.subheader(f"{result.get('agent', result.get('routed_to', 'general'))}: {result['status']}")
        if model_alias:
            st.caption(f"Model: {model_alias}; RAG: {rag_choice}")
        if "confidence" in result:
            st.caption(f"Routing confidence: {result['confidence']:.0%}")
        if "pipeline" in result:
            st.caption(f"Pipeline: {result['pipeline']} ({len(result['steps'])} completed stages)")
        if result.get("rag_snapshot"):
            st.caption(f"RAG snapshot: {result['rag_snapshot'].get('version', 'unversioned')}")
        st.code(result.get("response", result.get("error", "")))
    st.caption(f"Sandbox backend: {config.sandbox}; API is intentionally private-interface only.")


if __name__ == "__main__":
    main()
