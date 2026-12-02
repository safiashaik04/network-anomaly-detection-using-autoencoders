"""The autoencoder: model definition, training loop and scoring (PyTorch)."""
import time

import numpy as np
import torch
from torch import nn

from src import config as C


def pick_device(preferred: str | None = None) -> torch.device:
    """CPU by default. This model is tiny, so the CPU is fast enough, and the Mac
    GPU backend (MPS) crashed on this machine (PyTorch/macOS incompatibility).
    Use an NVIDIA GPU automatically if present; opt into the Mac GPU with --device mps."""
    if preferred:
        return torch.device(preferred)
    if torch.cuda.is_available():
        return torch.device("cuda")
    return torch.device("cpu")


class Autoencoder(nn.Module):
    """Squeeze n features down to a small code, then rebuild them."""

    def __init__(self, n_features: int, hidden=C.AE_HIDDEN, latent: int = C.AE_LATENT):
        super().__init__()
        enc, d = [], n_features
        for h in hidden:
            enc += [nn.Linear(d, h), nn.ReLU()]
            d = h
        enc += [nn.Linear(d, latent)]
        dec, d = [], latent
        for h in reversed(hidden):
            dec += [nn.Linear(d, h), nn.ReLU()]
            d = h
        dec += [nn.Linear(d, n_features)]   # linear output: inputs are standardised
        self.encoder = nn.Sequential(*enc)
        self.decoder = nn.Sequential(*dec)
        self.n_features, self.hidden, self.latent = n_features, list(hidden), latent

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


def _batches(n: int, batch_size: int, generator=None):
    idx = torch.randperm(n, generator=generator)
    for i in range(0, n, batch_size):
        yield idx[i:i + batch_size]


@torch.no_grad()
def _mean_loss(model: nn.Module, X: torch.Tensor, batch_size: int) -> float:
    model.eval()
    total = 0.0
    for i in range(0, len(X), batch_size):
        xb = X[i:i + batch_size]
        total += torch.sum((model(xb) - xb) ** 2).item()
    return total / (len(X) * X.shape[1])


def train_autoencoder(X_train: np.ndarray, X_val: np.ndarray,
                      epochs: int = C.AE_EPOCHS, patience: int = C.AE_PATIENCE,
                      batch_size: int = C.AE_BATCH_SIZE, lr: float = C.AE_LR,
                      device: str | None = None, seed: int = C.SEED, verbose: bool = True):
    """Train on normal traffic only. Returns (best model on CPU, history dict)."""
    torch.manual_seed(seed)
    gen = torch.Generator().manual_seed(seed)
    dev = pick_device(device)
    if verbose:
        print(f"Training on device: {dev}")

    Xtr = torch.tensor(X_train, dtype=torch.float32, device=dev)
    Xva = torch.tensor(X_val, dtype=torch.float32, device=dev)
    model = Autoencoder(X_train.shape[1]).to(dev)
    opt = torch.optim.Adam(model.parameters(), lr=lr)
    loss_fn = nn.MSELoss()

    history = {"train_loss": [], "val_loss": [], "epoch_seconds": []}
    best_val, best_state, bad_epochs = float("inf"), None, 0
    for epoch in range(1, epochs + 1):
        t0 = time.time()
        model.train()
        running, seen = 0.0, 0
        for b in _batches(len(Xtr), batch_size, generator=gen):
            xb = Xtr[b.to(dev)]
            opt.zero_grad()
            loss = loss_fn(model(xb), xb)
            loss.backward()
            opt.step()
            running += loss.item() * len(b)
            seen += len(b)
        tr_loss = running / seen
        va_loss = _mean_loss(model, Xva, batch_size * 4)
        secs = time.time() - t0
        history["train_loss"].append(tr_loss)
        history["val_loss"].append(va_loss)
        history["epoch_seconds"].append(secs)

        improved = va_loss < best_val - 1e-6
        if improved:
            best_val, bad_epochs = va_loss, 0
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
        else:
            bad_epochs += 1
        if verbose:
            print(f"Epoch {epoch:>3}  train {tr_loss:.5f}  val {va_loss:.5f}  "
                  f"({secs:.1f}s){'  *best' if improved else ''}")
        if bad_epochs >= patience:
            if verbose:
                print(f"Early stopping: no improvement for {patience} epochs.")
            break

    model = model.cpu()
    model.load_state_dict(best_state)
    history["best_val_loss"] = best_val
    history["epochs_run"] = len(history["train_loss"])
    history["device"] = str(dev)
    return model, history


@torch.no_grad()
def feature_errors(model: Autoencoder, X: np.ndarray, batch_size: int = 8192) -> np.ndarray:
    """Squared reconstruction error per row AND per feature, shape (n_rows, n_features).
    Row anomaly score = mean across features. Per-feature errors explain alerts later."""
    model.eval()
    out = np.empty(X.shape, dtype=np.float32)
    for i in range(0, len(X), batch_size):
        xb = torch.tensor(X[i:i + batch_size], dtype=torch.float32)
        out[i:i + batch_size] = ((model(xb) - xb) ** 2).numpy()
    return out


def save_model(model: Autoencoder, path) -> None:
    torch.save({"state_dict": model.state_dict(), "n_features": model.n_features,
                "hidden": model.hidden, "latent": model.latent}, path)


def load_model(path) -> Autoencoder:
    ckpt = torch.load(path, map_location="cpu")
    model = Autoencoder(ckpt["n_features"], ckpt["hidden"], ckpt["latent"])
    model.load_state_dict(ckpt["state_dict"])
    model.eval()
    return model
