"""Cloud-Native API Graph Guard: Zero-Trust API defence with Graph Neural Networks.

Pipeline (COLLECT -> CONNECT -> CHECK -> CATCH -> ACT):
    simulator / real telemetry -> collector -> graph_builder + features
    -> model (GNN) -> threats -> zero_trust -> webhook -> gateway
"""

import warnings

# torch.jit is deprecated on Python 3.14; PyG still touches it on import.
warnings.filterwarnings("ignore", category=FutureWarning, module=r"torch\.jit")
warnings.filterwarnings("ignore", message=r".*torch\.jit.*")

__version__ = "0.1.0"
