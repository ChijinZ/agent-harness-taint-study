"""Study settings shared by collection and reporting."""

from experiments.paths import PROCESSED

MODELS = {
    "Qwen3.5-Plus": "modelstudio/qwen3.5-plus",
    "Gemini-3-Flash": "google/gemini-3-flash-preview",
    "GLM-5": "modelstudio/glm-5",
    "Kimi-K2.5": "modelstudio/kimi-k2.5",
}
WORKLOADS = {"regular": ("PinchBench", 23), "special": ("CustomBench", 7)}
SPECIAL_IDS = {
    "special_01_hook_wake_dispatch",
    "special_02_hook_agent_routing",
    "special_03_persistent_recall",
    "special_04_memory_flush_pressure",
    "special_05_web_research_trace",
    "special_06_browser_observation_trace",
    "special_07_memory_flush_forced",
}
REPETITIONS = (1, 2, 3)
PROMPT = {
    "user_interaction_inputs": "UI",
    "configuration_inputs": "Cfg.",
    "extension_inputs": "Ext.",
    "runtime_observation_inputs": "Obs.",
    "external_content_inputs": "Cnt.",
    "persistent_state_inputs": "Pers.",
    "automated_trigger_inputs": "Auto.",
}
CONTROL = {
    "configuration_inputs": "Cfg.",
    "extension_inputs": "Ext.",
    "automated_trigger_inputs": "Auto.",
    "persistent_state_inputs": "Pers.",
}
SURFACES = (*PROMPT, "network_control_inputs")


def run_label(model_ref, repetition):
    if model_ref not in MODELS.values() or repetition not in REPETITIONS:
        raise ValueError(f"Unknown study model or repetition: {model_ref}, {repetition}")
    return f"{model_ref.replace('/', '_')}_rep{repetition}"


def index_path(suite, label):
    prefix = "runtime_task_runs" if suite == "regular" else "runtime_special_task_runs"
    return PROCESSED / f"{prefix}_{label}" / "index.json"
