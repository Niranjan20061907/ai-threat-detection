"""
The autoencoder: a network that learns to copy normal traffic.

    61 -> 32 -> 16 -> [8] -> 16 -> 32 -> 61

The middle layer is too small to copy the input directly, so the network
has to learn the PATTERNS of normal traffic (a GET to a page usually comes
with a browser UA, a modest size, a few requests a minute...). Trained on
normal traffic only. At inference, a request it can't rebuild well (high
reconstruction error) doesn't look like anything normal it has seen.

Training details, and why:
  * MSE loss         error = average squared difference, per row
  * AdamW            Adam with proper weight decay (a mild brake on overfitting)
  * BatchNorm        keeps each layer's inputs in a stable range, trains faster
  * Dropout          randomly drops units while training, so it can't rely
                     on any single path (less memorising)
  * gradient clip    caps a single bad batch's update
  * early stopping   stop when validation loss stops improving, keep the best
"""

import copy

import numpy as np
import torch
from torch import nn


class Autoencoder(nn.Module):
    def __init__(self, n_features: int, hidden: tuple[int, int] = (32, 16),
                 bottleneck: int = 8, dropout: float = 0.1) -> None:
        super().__init__()
        h1, h2 = hidden
        self.encoder = nn.Sequential(
            nn.Linear(n_features, h1), nn.BatchNorm1d(h1), nn.ReLU(), nn.Dropout(dropout),
            nn.Linear(h1, h2), nn.BatchNorm1d(h2), nn.ReLU(),
            nn.Linear(h2, bottleneck),
        )
        self.decoder = nn.Sequential(
            nn.Linear(bottleneck, h2), nn.ReLU(),
            nn.Linear(h2, h1), nn.ReLU(),
            nn.Linear(h1, n_features),
        )
        self.config = {"n_features": n_features, "hidden": list(hidden),
                       "bottleneck": bottleneck, "dropout": dropout}

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


def _loss(model: nn.Module, X: torch.Tensor) -> float:
    model.eval()
    with torch.no_grad():
        return float(nn.functional.mse_loss(model(X), X))


def train_autoencoder(X_train: np.ndarray, X_val: np.ndarray, epochs: int = 40,
                      seed: int = 0, batch_size: int = 256, lr: float = 1e-3,
                      patience: int = 5) -> tuple[Autoencoder, dict]:
    """Train on NORMAL rows only. Returns the best model (by val loss) and its history."""
    torch.manual_seed(seed)
    order = torch.Generator().manual_seed(seed)
    train = torch.as_tensor(X_train, dtype=torch.float32)
    val = torch.as_tensor(X_val, dtype=torch.float32)

    model = Autoencoder(train.shape[1])
    optimiser = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    history: dict = {"train_loss": [], "val_loss": [], "best_epoch": 0}
    best_state, best_val, waited = copy.deepcopy(model.state_dict()), float("inf"), 0

    for epoch in range(epochs):
        model.train()
        total, seen = 0.0, 0
        for batch in torch.randperm(len(train), generator=order).split(batch_size):
            if len(batch) < 2:
                continue            # BatchNorm needs at least 2 rows
            x = train[batch]
            optimiser.zero_grad()
            loss = nn.functional.mse_loss(model(x), x)
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.0)
            optimiser.step()
            total, seen = total + loss.item() * len(batch), seen + len(batch)

        val_loss = _loss(model, val)
        history["train_loss"].append(total / max(seen, 1))
        history["val_loss"].append(val_loss)
        if val_loss < best_val:
            best_val, waited, history["best_epoch"] = val_loss, 0, epoch
            best_state = copy.deepcopy(model.state_dict())
        else:
            waited += 1
            if waited >= patience:
                break

    model.load_state_dict(best_state)
    model.eval()
    return model, history


def reconstruction_error(model: Autoencoder, X: np.ndarray) -> np.ndarray:
    """Mean squared error per row: how badly the model rebuilt each request."""
    model.eval()
    with torch.no_grad():
        x = torch.as_tensor(X, dtype=torch.float32)
        return ((model(x) - x) ** 2).mean(dim=1).numpy().astype(np.float64)
