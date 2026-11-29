"""Lightweight local Streamlit interface; never exposes a network listener itself."""

from pathlib import Path
import os
from time import perf_counter
import uuid


def main() -> None:
    try:
        import streamlit as st
    except ImportError as exc:
        raise RuntimeError("UI support requires `pip install .[ui]`") from exc

    from framework.bootstrap import build_orchestrator
    from framework.config import load_config
    from framework.onboarding import choose_tier, detect_hardware, read_resource_usage, write_profile
    from framework.orchestrator import EventLogger

    def friendly_error(error: Exception) -> str:
        message = str(error).casefold()
        if any(word in message for word in ("out of memory", "cuda error: out of memory", "vram")):
            return "The selected model ran out of memory. Close other GPU apps or choose a smaller model in Advanced settings."
        if "not found" in message or "model missing" in message:
            return "A required model is missing. Run setup again to download the selected models."
        if any(word in message for word in ("connection refused", "failed to establish a new connection", "ollama")):
            return "The local model service is unavailable. Start Ollama and try again."
        if "timeout" in message or "timed out" in message:
            return "The analysis took too long to respond. Try a shorter task or a smaller model."
        return "The analysis could not be completed. Open Advanced details for the technical error."

    @st.cache_resource
    def runtime():
        config_dir = Path(os.environ.get("CYBER_AGENT_CONFIG_DIR", Path(__file__).parents[1] / "framework" / "config"))
        config = load_config(config_dir, "local")
        logger = EventLogger(config.data_dir / "eval_logs.db")
        return config, logger, build_orchestrator(config, logger)

    config, _, orchestrator = runtime()
    st.title("Cyber-Agent Framework")
    st.caption("Local defensive analysis. Every decision is written to the audit event store.")
    st.info("Safe mode is active. The available tools analyze local files and supplied text; they do not launch scans or exploit targets.")
    try:
        usage = read_resource_usage()
        ram_label = (
            f"{usage.ram_used_gb:.1f} / {usage.ram_total_gb:.1f} GB"
            if usage.ram_used_gb is not None and usage.ram_total_gb is not None else "Unavailable"
        )
        vram_label = (
            f"{usage.vram_used_gb:.1f} / {usage.vram_total_gb:.1f} GB"
            if usage.vram_used_gb is not None and usage.vram_total_gb is not None else "Unavailable"
        )
        resource_columns = st.columns(2)
        resource_columns[0].metric("RAM in use", ram_label)
        resource_columns[1].metric("GPU memory in use", vram_label, help=usage.gpu_name or "Live VRAM telemetry requires nvidia-smi.")
        if usage.ram_used_gb is not None and usage.ram_total_gb:
            st.progress(min(1.0, usage.ram_used_gb / usage.ram_total_gb), text="RAM usage")
        if usage.vram_used_gb is not None and usage.vram_total_gb:
            st.progress(min(1.0, usage.vram_used_gb / usage.vram_total_gb), text="GPU memory usage")
    except Exception:
        st.caption("Live memory usage is unavailable on this system.")

    pipeline_choices = [f"pipeline: {name}" for name in sorted(config.pipelines)]
    choice = st.selectbox("Workflow", ["automatic", *sorted(name for name in orchestrator.agents if name != "general"), *pipeline_choices])
    configured_agent = orchestrator.agents.get(choice)
    model_alias = None
    context_length = None
    rag_choice = "configured"
    selected_tools = ()
    with st.expander("Advanced settings", expanded=False):
        if configured_agent:
            configured_model = config.agents[choice].model
            model_alias = st.selectbox(
                "Model",
                sorted(config.models),
                index=sorted(config.models).index(configured_model),
            )
            default_context = config.model_contexts.get(model_alias, 8192)
            context_length = st.number_input(
                "Context length",
                min_value=2048,
                max_value=32768,
                step=1024,
                value=default_context,
                help="Larger contexts use more memory. Defaults are selected for each model role.",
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
        st.caption(f"Step limit: {config.max_steps_per_task} per task. Local inference has no API charge; token and time caps are not configured yet.")
        config_override = os.environ.get("CYBER_AGENT_CONFIG_DIR")
        if config_override:
            if st.button("Reset model defaults"):
                detected = detect_hardware()
                reset_tier = choose_tier(detected.vram_gb)
                write_profile(config_override, reset_tier)
                runtime.clear()
                st.rerun()
    task = st.text_area("Task", placeholder="Paste scan output, a log question, or code to review.")
    if st.button("Run analysis", disabled=not task.strip()):
        task_id = str(uuid.uuid4())
        started = perf_counter()
        with st.spinner("Running the controlled pipeline..."):
            try:
                if choice == "automatic":
                    result = orchestrator.dispatch_auto(task, task_id=task_id)
                elif choice.startswith("pipeline: "):
                    pipeline_name = choice.removeprefix("pipeline: ")
                    steps = orchestrator.pipeline(task, config.pipelines[pipeline_name], task_id=task_id)
                    result = {**steps[-1], "pipeline": pipeline_name, "steps": steps}
                else:
                    from framework.adapters import ChromaRAG, OllamaBackend

                    selected_rag = configured_agent.rag
                    if rag_choice == "none":
                        selected_rag = None
                    elif rag_choice != "configured":
                        source = config.rag_sources[rag_choice]
                        selected_rag = ChromaRAG(source.collection, source.path)
                    selected_model = OllamaBackend(config.models[model_alias], num_ctx=context_length)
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
                    if orchestrator.state and orchestrator.state.reserve_step(task_id, choice, config.max_steps_per_task) is None:
                        raise RuntimeError("task step limit reached")
                    result = selected_agent.run(task, task_id=task_id)
            except Exception as exc:
                st.error(friendly_error(exc))
                with st.expander("Advanced details"):
                    st.exception(exc)
                return
        elapsed = perf_counter() - started
        step_count = orchestrator.state.count_kind(task_id, "agent_started") if orchestrator.state else 1
        st.caption(f"Task budget: {step_count} / {config.max_steps_per_task} steps; {elapsed:.1f} seconds elapsed; local inference cost $0. Token usage is not currently reported by the backend.")
        st.subheader(f"{result.get('agent', result.get('routed_to', 'general'))}: {result['status']}")
        if model_alias:
            st.caption(f"Model: {model_alias}; RAG: {rag_choice}")
        if "confidence" in result:
            st.caption(f"Routing confidence: {result['confidence']:.0%}")
        if "pipeline" in result:
            st.caption(f"Pipeline: {result['pipeline']} ({len(result['steps'])} completed stages)")
        if result.get("rag_snapshot"):
            st.caption(f"RAG snapshot: {result['rag_snapshot'].get('version', 'unversioned')}")
        if result.get("status") == "ok":
            st.code(result.get("response", ""))
        else:
            st.error(friendly_error(RuntimeError(str(result.get("error", "Analysis failed.")))))
            with st.expander("Advanced details"):
                st.code(result.get("error", "No further error details were recorded."))
    st.caption(f"Sandbox backend: {config.sandbox}; API is intentionally private-interface only.")


if __name__ == "__main__":
    main()
