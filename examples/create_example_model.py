"""Train a small classifier on made up data, so there is something to try ModelGuard on.

Writes:
    examples/example_model.pt   - the weights
    examples/example_model.pt2  - the same model exported with its layers, for the attacks
    examples/example_data.npz   - X_train, y_train, X_test and y_test
"""

import numpy as np
import torch
import torch.nn as nn

rng = np.random.RandomState(42)

N_FEATURES = 10
N_TRAIN = 2000
N_TEST = 500


# Ten random numbers per row. A weighted sum of them plus some noise decides the class.
def make_data(n, rng):
    X = rng.randn(n, N_FEATURES).astype(np.float32)
    weights = np.array([0.5, 1.2, -0.3, 0.8, -0.5, 0.2, 0.9, -0.4, 0.6, -0.1])
    scores = X @ weights + rng.randn(n) * 0.5
    y = (scores > 0).astype(np.int64)
    return X, y


X_train, y_train = make_data(N_TRAIN, rng)
X_test, y_test = make_data(N_TEST, rng)

# Build and train a small MLP
model = nn.Sequential(
    nn.Linear(N_FEATURES, 64),
    nn.ReLU(),
    nn.Linear(64, 64),
    nn.ReLU(),
    nn.Linear(64, 2),
)

optimizer = torch.optim.Adam(model.parameters(), lr=0.001)
loss_fn = nn.CrossEntropyLoss()

X_t = torch.tensor(X_train)
y_t = torch.tensor(y_train)

for epoch in range(50):
    optimizer.zero_grad()
    logits = model(X_t)
    loss = loss_fn(logits, y_t)
    loss.backward()
    optimizer.step()

# Evaluate
model.eval()
with torch.no_grad():
    train_acc = (model(X_t).argmax(1) == y_t).float().mean().item()
    test_acc = (model(torch.tensor(X_test)).argmax(1) == torch.tensor(y_test)).float().mean().item()

print(f"Train accuracy: {train_acc:.3f}")
print(f"Test accuracy:  {test_acc:.3f}")

# Save
torch.save(model.state_dict(), "examples/example_model.pt")
batch = {0: torch.export.Dim("batch")}  # any number of rows at a time
program = torch.export.export(model, (X_t[:2],), dynamic_shapes=(batch,))
for node in program.graph.nodes:
    node.meta.pop("stack_trace", None)  # full of paths from this machine
torch.export.save(program, "examples/example_model.pt2")
np.savez("examples/example_data.npz", X_train=X_train, y_train=y_train, X_test=X_test, y_test=y_test)

print("Saved examples/example_model.pt, examples/example_model.pt2 and examples/example_data.npz")
