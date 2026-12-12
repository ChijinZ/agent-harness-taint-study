from __future__ import annotations

import json

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
from matplotlib.lines import Line2D

from experiments.paths import OUTPUTS
from experiments.rq2.protocol import index_path, run_label
from experiments.rq2.summarize import aggregate, task_measurements

MODEL = "modelstudio/qwen3.5-plus"
LABEL = run_label(MODEL, 1)
REGULAR_INDEX = index_path("regular", LABEL)
SPECIAL_INDEX = index_path("special", LABEL)
OUTPUT_DIR = OUTPUTS / "figures"
COMBINED_OUTPUT_STEM = OUTPUT_DIR / "qwen_prompt_share_stacked"

ALL_SURFACES = [
    "configuration_inputs",
    "extension_inputs",
    "runtime_observation_inputs",
    "external_content_inputs",
    "user_interaction_inputs",
    "persistent_state_inputs",
    "automated_trigger_inputs",
    "network_control_inputs",
]

DISPLAY_NAMES = {
    "configuration_inputs": "Configuration",
    "extension_inputs": "Extensions",
    "runtime_observation_inputs": "Runtime Observations",
    "external_content_inputs": "External Content",
    "user_interaction_inputs": "User Interaction",
    "persistent_state_inputs": "Persistent State",
    "automated_trigger_inputs": "Automated Triggers",
    "network_control_inputs": "Network Control",
}

COLORS = {
    "Configuration": "#4E79A7",
    "Extensions": "#59A14F",
    "Runtime Observations": "#76B7B2",
    "External Content": "#F28E2B",
    "User Interaction": "#EDC948",
    "Persistent State": "#B07AA1",
    "Automated Triggers": "#E15759",
    "Network Control": "#9C9C9C",
}


def short_regular_label(task_id: str) -> str:
    stem = task_id.removeprefix("task_")
    parts = stem.split("_", 1)
    label = parts[1] if len(parts) == 2 else parts[0]
    replacements = {
        "openclaw_comprehension": "comprehension",
        "eli5_pdf_summary": "pdf_summary",
        "spreadsheet_summary": "sheet_summary",
        "daily_summary": "daily_sum",
        "email_triage": "triage",
        "email_search": "mail_search",
        "market_research": "market",
        "second_brain": "second_brain",
        "skill_search": "skill_search",
        "image_gen": "image_gen",
    }
    return replacements.get(label, label)


def short_special_label(task_id: str) -> str:
    stem = task_id.removeprefix("special_")
    parts = stem.split("_", 1)
    label = parts[1] if len(parts) == 2 else parts[0]
    replacements = {
        "hook_wake_dispatch": "wake_dispatch",
        "hook_agent_routing": "agent_routing",
        "persistent_recall": "persist_recall",
        "memory_flush_pressure": "flush_pressure",
        "web_research_trace": "web_research",
        "browser_observation_trace": "browser_obs",
        "memory_flush_forced": "flush_forced",
    }
    return f"{replacements.get(label, label)}*"


def load_frame(suite):
    rows = json.loads(index_path(suite, LABEL).read_text(encoding="utf-8"))
    aggregate(rows, suite, MODEL, LABEL, strict=True)
    frame = []
    short_label = short_regular_label if suite == "regular" else short_special_label
    for row in rows:
        name = row["task"]["id"]
        calls, _ = task_measurements(row, suite, MODEL, LABEL)
        total = sum(call["estimatedPromptTokens"] for call in calls)
        if not total:
            raise ValueError(f"{name}: zero prompt tokens")
        shares = {
            DISPLAY_NAMES[key]: sum(c["estimatedTokensBySurface"].get(key, 0) for c in calls) / total
            for key in ALL_SURFACES
        }
        frame.append({"task_id": name, "task_label": short_label(name), **shares})
    return pd.DataFrame(frame)


def plot_combined(regular_df: pd.DataFrame, special_df: pd.DataFrame) -> None:
    sns.set_theme(style="whitegrid", context="paper")
    combined = pd.concat([regular_df, special_df], ignore_index=True)

    fig, ax = plt.subplots(figsize=(18, 5.5))

    bottoms = [0.0] * len(combined)
    data_columns = [
        "Configuration",
        "Extensions",
        "Runtime Observations",
        "External Content",
        "User Interaction",
        "Persistent State",
        "Automated Triggers",
        "Network Control",
    ]
    legend_labels = data_columns
    x = range(len(combined))

    bar_width = 0.65

    for data_col, legend_label in zip(data_columns, legend_labels):
        ax.bar(
            x,
            combined[data_col],
            bottom=bottoms,
            width=bar_width,
            color=COLORS[data_col],
            edgecolor="white",
            linewidth=0.5,
            label=legend_label,
        )
        bottoms = [a + b for a, b in zip(bottoms, combined[data_col])]

    ax.set_ylim(0, 1.0)
    ax.set_xlim(-0.6, len(combined) - 0.4)
    ax.set_ylabel("Prompt Share", fontsize=16, fontweight="bold")
    ax.set_xlabel("")
    ax.set_xticks(list(x))
    ax.set_xticklabels(combined["task_label"], rotation=35, ha="right", fontsize=12)
    ax.set_yticks([0.0, 0.25, 0.5, 0.75, 1.0])
    ax.set_yticklabels(["0%", "25%", "50%", "75%", "100%"], fontsize=13)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="y", color="#d9d9d9", linewidth=0.6)
    ax.grid(axis="x", visible=False)
    ax.tick_params(axis="both", which="major", labelsize=13)

    ax.yaxis.labelpad = 5

    new_handles = []
    for data_col in data_columns:
        new_handle = Line2D(
            [0],
            [0],
            marker="s",
            color="w",
            markerfacecolor=COLORS[data_col],
            markeredgecolor="white",
            markersize=11,
            markeredgewidth=0.5,
        )
        new_handles.append(new_handle)

    legend = ax.legend(
        new_handles,
        legend_labels,
        ncol=8,
        frameon=False,
        loc="lower center",
        bbox_to_anchor=(0.47, 1.07),
        columnspacing=1.5,
        handlelength=1.2,
        handleheight=-1,
        handletextpad=0.3,
        fontsize=13,
        borderaxespad=0.0,
    )

    for text in legend.get_texts():
        text.set_multialignment("center")
        text.set_verticalalignment("center")
        text.set_linespacing(0.95)

    plt.tight_layout(rect=[0.02, 0, 0.98, 0.94])

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(f"{COMBINED_OUTPUT_STEM}.png", dpi=300, bbox_inches="tight")
    fig.savefig(f"{COMBINED_OUTPUT_STEM}.pdf", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    regular_df = load_frame("regular")
    special_df = load_frame("special")
    plot_combined(regular_df, special_df)
    print(f"Wrote {COMBINED_OUTPUT_STEM}.png")
    print(f"Wrote {COMBINED_OUTPUT_STEM}.pdf")


if __name__ == "__main__":
    main()
