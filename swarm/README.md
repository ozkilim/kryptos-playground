# Running the K4 swarm

The swarm machinery is a separate, problem-independent harness: [swarmlab](https://github.com/ozkilim/swarmlab).
This repository plugs into it through [`swarm.toml`](../swarm.toml). What stays here is everything specific to K4:

| File | Role |
|---|---|
| `swarm.toml` | the handshake: prompts, the result-card rules, the files a worker may leave, the hooks below |
| `swarm/WORKER_PROMPT.md` | the brief for a worker testing one idea (filled in by the harness) |
| `swarm/IDEATOR_PROMPT.md` | the brief for the idea generator |
| `swarm/seed_ideas.json` | the ideas a fresh queue starts with |
| `swarm/check_card.py` | the judge: a card without a complete negatives entry is refused |
| `swarm/record.py` | after a merge: files the negative, updates `campaign/ideas.json`, rebuilds `campaign/SWARM.md` |

Each idea leaves `attacks/N_*.py`, `tests/test_idea_N.py`, `campaign/swarm/N.json` + `N.md` and a line in
`experiments/ledger.csv`; after merging, the harness runs `tests/test_idea_N.py` (and `make test` every 10th merge).

```
pip install -e ../swarmlab          # or: export PYTHONPATH=/path/to/swarmlab, then use python -m swarmlab
swarm up --setup classic --workers 3 --agent fable --slots 2 --set low_water=12
swarm status
swarm report                        # compare setups (classic, critic, solo, or your own) by results per agent-hour
swarm down
```

The state (queue, worktrees, logs) lives in `.swarm/`, the same place and format the old `swarm/swarm.py` used,
so an existing queue carries over. Results are committed to `main`; nothing is ever pushed, and the paid K4 check
is never run. See the swarmlab README for setups, options and the usage-limit handling.

## Local models (tried November 2026: not strong enough)

The whole swarm was run once on a local open model (Inkling 2 Mini on one GPU; ideators and critic through
swarmlab's `local` agent, workers through OpenCode). Ideators and the critic ran, but the ideas were weak repeats,
the critic rejected everything, and no worker wrote an attack or a result card in 110 minutes. Nothing from that
run was merged. Details are in the swarmlab README ("Local models"). Every result in this repository so far comes
from Claude-backed workers.
