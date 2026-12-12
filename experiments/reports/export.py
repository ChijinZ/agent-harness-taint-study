"""Generate each report whose local inputs are available."""


def main() -> None:
    from experiments.reports import alberg, prompt_share, tables

    tables.main()
    for label, inputs, render in (
        ("prompt shares", [prompt_share.REGULAR_INDEX, prompt_share.SPECIAL_INDEX], prompt_share.main),
        ("Alberg diagram", [alberg.DEFAULT_INPUT], alberg.main),
    ):
        missing = [str(path) for path in inputs if not path.is_file()]
        if missing:
            print(f"Skipping {label}. Missing {', '.join(missing)}")
        else:
            render()


if __name__ == "__main__":
    main()
