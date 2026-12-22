"""Train the anomaly GNN (benign traffic) and the attack-path GNN (labelled attack windows).

    python -m graphguard.train                 both models
    python -m graphguard.train --only paths    attack-path GNN only (needs the anomaly model)
"""

import argparse
import time

from . import config
from .model import GraphGuardModel
from .pipeline import GuardEngine, train_default_model, train_path_model


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--only", choices=["anomaly", "paths"])
    p.add_argument("--windows", type=int, default=config.TRAIN_WINDOWS)
    p.add_argument("--calibration", type=int, default=config.CALIBRATION_WINDOWS)
    p.add_argument("--epochs", type=int, default=config.TRAIN_EPOCHS)
    p.add_argument("--path-windows", type=int, default=config.PATH_TRAIN_WINDOWS)
    p.add_argument("--path-epochs", type=int, default=config.PATH_TRAIN_EPOCHS)
    p.add_argument("--seed", type=int, default=1)
    a = p.parse_args()

    t0 = time.perf_counter()
    if a.only != "paths":
        model = train_default_model(seed=a.seed, windows=a.windows, calibration=a.calibration, epochs=a.epochs)
        model.save(config.MODEL_PATH)
        print("\ncalibrated thresholds (99th percentile of benign error):")
        for kind, per_type in model.thresholds.items():
            print(f"  {kind:7s} " + "  ".join(f"{t}={v:.3f}" for t, v in per_type.items()))
        print(f"saved {config.MODEL_PATH}  ({time.perf_counter() - t0:.1f}s)\n")
    if a.only != "anomaly":
        t1 = time.perf_counter()
        engine = GuardEngine(GraphGuardModel.load(config.MODEL_PATH))
        path_model = train_path_model(engine, windows=a.path_windows, epochs=a.path_epochs, seed=a.seed + 2)
        path_model.save(config.PATH_MODEL_PATH)
        print(f"saved {config.PATH_MODEL_PATH}  ({time.perf_counter() - t1:.1f}s)")


if __name__ == "__main__":
    main()
