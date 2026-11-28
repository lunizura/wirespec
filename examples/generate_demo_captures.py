from __future__ import annotations

from pathlib import Path

from wirespec.synthetic_pcaps import make_demo_captures


def main() -> None:
    samples_dir = Path(__file__).resolve().parent / "samples"
    written = make_demo_captures(samples_dir)
    for name, data in written.items():
        print(f"Generated {samples_dir / name} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
