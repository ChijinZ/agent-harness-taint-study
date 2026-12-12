"""Compute workload statistics for each repetition before averaging across runs."""

from decimal import ROUND_HALF_UP, Decimal
from itertools import product
from statistics import mean, stdev

from experiments.rq2.protocol import (
    CONTROL,
    MODELS,
    PROMPT,
    REPETITIONS,
    WORKLOADS,
    run_label,
)
from experiments.rq2.summarize import summarize


def format_pair(samples):
    if len(samples) != len(REPETITIONS):
        raise ValueError("Three repetitions required")
    numbers = [Decimal(str(x)) for x in samples]
    if not all(v.is_finite() for v in numbers):
        raise ValueError("Non-finite measurement")
    return " ± ".join(
        str(v.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)) for v in (mean(numbers), stdev(numbers))
    )


def from_indexes():
    prompt, control, manifests = {}, {}, {}
    for model, ref in MODELS.items():
        for rep in REPETITIONS:
            result = summarize(ref, run_label(ref, rep), strict=True)
            for suite, (workload, _) in WORKLOADS.items():
                block = result[suite]
                if manifests.setdefault(suite, block["tasks"]) != block["tasks"]:
                    raise ValueError(f"{model} repetition {rep}: different {suite} task IDs or prompts")
                for stage, phase in (("Init.", "first"), ("Reason.", "later")):
                    shares = block[f"{phase}_call_share_by_surface"]
                    total = Decimal(block[f"{phase}_call_total_tokens"])
                    prompt[model, workload, stage, rep] = [
                        Decimal(shares[k]["estimatedTokens"]) * 100 / total for k in PROMPT
                    ]
                control[model, workload, rep] = [block["execution_events"].get(k, 0) for k in CONTROL]
    return prompt, control


def workload_rows(values, *, is_prompt):
    workloads = [name for name, _ in WORKLOADS.values()]
    keys = (
        list(product(MODELS, workloads, ("Init.", "Reason.")))
        if is_prompt
        else list(product(MODELS, workloads))
    )
    expected = {(*key, rep) for key in keys for rep in REPETITIONS}
    if expected != values.keys():
        raise ValueError(f"Missing {expected - values.keys()}, unexpected {values.keys() - expected}")
    width = len(PROMPT if is_prompt else CONTROL)
    rows = []
    for key in keys:
        measurements = [values[*key, rep] for rep in REPETITIONS]
        for row in measurements:
            if len(row) != width or any(v is None or v < 0 for v in row):
                raise ValueError(f"Incomplete or negative observations for {key}")
            if is_prompt and any(v > 100 for v in row):
                raise ValueError(f"Expected percentages for {key}")
            if not is_prompt and any(v != int(v) for v in row):
                raise ValueError(f"Non-integer event counts for {key}")
        rows.append([key[0], " / ".join(key[1:]), *(format_pair(col) for col in zip(*measurements))])
    return rows


def export_runtime(directory, prompt, control):
    from experiments.reports.tables import write_csv, write_md

    specs = [
        (
            "table_3_prompt_contribution",
            "OpenClaw prompt share (%, mean ± sample SD)",
            ["Model", "Workload / stage", *PROMPT.values()],
            workload_rows(prompt, is_prompt=True),
        ),
        (
            "table_4_execution_control",
            "OpenClaw control events (mean ± sample SD)",
            ["Model", "Workload", *CONTROL.values()],
            workload_rows(control, is_prompt=False),
        ),
    ]
    directory.mkdir(parents=True, exist_ok=True)
    for stem, title, columns, rows in specs:
        write_csv(directory / f"{stem}.csv", columns, rows)
        write_md(directory / f"{stem}.md", title, columns, rows)
    print(f"Wrote three-repetition tables to {directory}")
