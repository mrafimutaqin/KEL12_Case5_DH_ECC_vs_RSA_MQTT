"""
plot_results.py
Reads results_case5.csv and produces comparison graphs:
  1. Computational delay vs message size (per algorithm/key size)
  2. Communication delay vs message size (per algorithm/key size)

Run this AFTER run_experiment.py has produced results_case5.csv
"""

import pandas as pd
import matplotlib.pyplot as plt

df = pd.read_csv("results_case5.csv")

summary = (
    df.groupby(["algo", "msg_size"])[["comp_total", "comm_delay"]]
    .mean()
    .reset_index()
)

# Save the numeric summary too (useful to paste into the report table)
summary.to_csv("summary_case5.csv", index=False)
print(summary)

PLOTS = [
    ("comp_total", "Average Computational Delay (s)",
     "Computational Delay vs Message Size", "computational_delay.png"),
    ("comm_delay", "Average Communication Delay (s)",
     "Communication Delay vs Message Size", "communication_delay.png"),
]

for metric, ylabel, title, fname in PLOTS:
    plt.figure(figsize=(8, 5))
    for algo in summary["algo"].unique():
        sub = summary[summary["algo"] == algo]
        plt.plot(sub["msg_size"], sub[metric], marker="o", label=algo)
    plt.xlabel("Message size (bytes)")
    plt.ylabel(ylabel)
    plt.title(title)
    plt.legend()
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(fname, dpi=150)
    print(f"Saved {fname}")
