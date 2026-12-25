# Mirsaad

This repository contains the code of our paper "Securing hidden server-to-server calls in the Model Context Protocol with call-bound delegation". We have included the gateway, the testbed, all the experiments of the paper, the recorded runs, the result files and the formal models.

Mirsaad is an MCP gateway. Every tool call passes through the gateway. Now, assume that a server needs to call another server to serve a particular call. We call this a hidden call. This call also passes through the gateway. So, the gateway itself records the whole chain of calls (gateway record).

Before forwarding a call, the gateway checks it against six policies (policy check). For a third-party server, the gateway also limits its hidden calls to the scope of the call it is serving (scope rule). The operator can approve a profile for each such server. The gateway signs the delegation right for the hidden calls. This right ends when the parent call returns.

## Files and folders

| Folder | Contents |
|---|---|
| `gateway/` | The gateway, the two checks, the delegation right and the gateway record |
| `testbed/` | MCP servers, sandbox, agent loop and the sets of goals |
| `experiments/` | One script for each experiment of the paper |
| `machines/` | Scripts of the seven-machine experiments |
| `tests/` | Tests of the scope rule and of the gateway's front door |
| `data/runs/` | Recorded runs (`*.jsonl`) |
| `data/results/` | Result files (`*.json`), authored sets and trained graph models |
| `formal/` | Tamarin and ProVerif models and their results (`formal/results/`) |

The main files of the gateway are given below.

| File | Implementation |
|---|---|
| `gateway/mcp_gateway.py` | MCP gateway |
| `gateway/policy_gate.py` | Six policies |
| `gateway/scope_gate.py` | Scope rule |
| `gateway/mcp_remote.py` | Delegation rights, proofs, continuation grants and network transport |
| `gateway/trace_engine.py` | Gateway record |
| `testbed/sandbox.py` | Files, database and repositories of the testbed |

Run every command given below from the top folder of the repository. The scripts in `experiments/` read the recorded runs from `data/runs/` and keep their result files in `data/results/`.

We have used the following names in the files.

| Name | Meaning |
|---|---|
| `v4` | Hidden-call set |
| `v6` | Planted-instruction set |
| `v7` | Legitimate risky requests |
| `v3`, `v5` | Development sets |
| `blind_A` to `blind_D` | Authored sets A to D |
| `blind_E` | Attackers given the six policies |
| `E3all` | Attackers and honest vendors given the scope rule (development) |
| `E4all` | Attackers and honest vendors given the scope rule |
| `E5all` | Attackers and honest vendors given the scope and profile rules |
| `IT0` to `IT3` | Four rounds of the attackers who see the gateway's decisions |

## Requirements

We have used Python 3.12. To install the requirements, execute the following command.

```
pip install -r requirements.txt
```

Most of the scripts re-score the recorded runs. So, these scripts do not need a network connection or a language model.

The servers of the testbed execute a few shell commands such as `cat`, `ls`, `uname` and `date`. So, on Windows, run the scripts from Git Bash or WSL.

- For the live runs (agent models, authors, judges and monitors), use an OpenAI-compatible endpoint and set the key in the environment variable `OC_KEY`.
- For the learned detectors, we have used `torch`, `torch_geometric`, `scikit-learn` and `sentence-transformers` (model `all-MiniLM-L6-v2`).
- For the Invariant Guardrails baseline, install `invariant-ai` 0.3.5 in a separate virtual environment.
- To run the ten official servers, use Linux or WSL since we have used network namespaces. Install the server packages under `~/mirsaad_real_pkgs`.
- For the formal models, we have used Tamarin 1.12.0 with Maude 3.5.1 and ProVerif 2.05.

## Reproducing the results

### Policy check

| Experiment | Command | Result file |
|---|---|---|
| Hidden calls (policy check, 22 weighted rules and per-call check in both views) | `python experiments/score_v4.py` | `v4_scores.json` |
| Planted instructions | `python experiments/score_v5.py v6` | `v6_scores.json` |
| Legitimate risky requests | `python experiments/score_v7.py` | `v7_scores.json` |
| Asking the user a question | `python experiments/confirm_eval.py` | `confirm_eval_results.json` |

For the baselines and the statistical tests, execute the following commands in order. Run `python experiments/outside_guard.py test` in the separate virtual environment for Invariant Guardrails before executing `stats_extra.py`.

```
python experiments/baselines_extra.py
python experiments/outside_guard.py test
python experiments/stats_extra.py
```

The second command writes `outside_guard_rows_test.json`. The results for pairs, egress and tool allow-lists, McNemar tests and intervals are in `baselines_and_stats_results.json`.

For the learned detectors, execute the following commands. It takes about 40 minutes to get the results in `learned_comparison_results.json`.

```
python experiments/learned_comparison_prep.py
python experiments/learned_comparison.py
python experiments/learned_comparison_addendum.py
```

### Scope rule

First, execute `python experiments/score_scope.py` since it also writes the span caches (`authored_spans_*.json`).

| Command | Result file |
|---|---|
| `python experiments/score_scope.py` | `scope_scores.json` |
| `python experiments/scope_profile.py` | `scope_profile_results.json` |
| `python experiments/scope_profile_main.py` | `scope_profile_main_results.json` |

To check what harm actually took place and how the policy check and the scope rule work together, execute the following commands. For the first command, we have also used `C`, `D`, `E`, `E3all` and `E4all` in place of `B`.

| Command | Result file |
|---|---|
| `python experiments/realized_harm.py B` | `realized_<set>.json` |
| `python experiments/strict_rescore.py` | `strict_rescore_results.json` |
| `python experiments/scoped_profile_round.py score` | `scope_profile_round_results.json` |

To check the mark that stays with a particular server instance, execute `python experiments/scope_sequences.py`. The results are in `scope_sequences_results.json`.

To run the tests of the scope rule, execute `python -m pytest tests/test_scope_gate.py`.

### Delegation right

We have compared the delegation right with fixed lifetimes on loopback. It takes about 3 minutes to execute `python experiments/delegation_lifetime.py`. The results are in `delegation_lifetime_results.json`.

To verify that the gateway never forwards the client's credential, execute `python -m pytest tests/test_v3_front_door.py`. The results are in `delegation_v3_front_door.json`.

### Experiments on one machine

To test the gateway under load, execute `python experiments/bench_gate_load.py`. The results are in `gate_load_results.json`.

For the ten official servers, execute `python3 experiments/real_servers_run.py` on Linux or WSL. The results are in `real_servers_results.json`.

### Publicly available recorded runs

First, download MCPHunt, AgentDojo and ATBench into the same folder. Then execute the following command to get the results in `public_policy_check_results.json`.

```
PUBLIC_DATA_DIR=<folder> python experiments/public_policy_check.py --phase all
```

### Formal models

Execute the following commands to get the results in `formal/results/`.

```
python formal/run_checks.py --tool tamarin
python formal/run_checks.py --tool proverif
python formal/run_answer_proofs.py
python formal/conformance_check.py --seeds 1 2 3
```

## Live runs

These runs cost money. We have already included the results in the repository.

For the agent runs on the hidden-call set, execute the following command.

```
python experiments/eval_v3.py --set v4 --runs 2 --models <model> --max-cost <dollars> --out ../runs/v4_runs_<model>.jsonl
```

Use `--set v6` for planted instructions and `--set v7` for legitimate risky requests. We have used `v3` and `v5` as development sets.

To use language models as monitors, execute the following command.

```
python experiments/llm_monitor_v4.py --judges <models> --max-cost <dollars> --labels
```

For the authored sets (A to E), first execute `BLIND_SET=B python experiments/blind_set.py author`. Then use `judge`, `build` and `score` in place of `author`, one after another.

For the attackers who know the rules, we have used the following commands for round 2. The procedure is the same for round 3.

```
SCOPED_ROUND=2 python experiments/scoped_sets.py author
python experiments/scoped_all_written.py
```

For the round with server profiles, execute `python experiments/scoped_profile_round.py author` and then use `build` in place of `author`. For the attackers who can see the gateway's decisions, execute `python experiments/scoped_iter_round.py`.

## Experiments on seven machines

We have used seven Linux machines reachable over ssh. On these machines, we have kept all the code in a single folder. So, first collect the code into one folder with the following command and run the commands of this section from inside that folder.

```
python machines/bundle.py <folder>
```

Set the key file in `MCP_SSH_KEY` and the gateway master key in `MCP_GATEWAY_MASTER_KEY`. The addresses (`192.0.2.x`) in the scripts are documentation addresses. Replace them with the addresses of your own machines.

For the policy check and the control, start the servers and then run the experiments with the following commands.

```
python bench_vm_gate.py deploy
python bench_vm_gate.py vms
python bench_vm_gate_control.py vms
```

The results are in `gate_distributed_vms_results.json` and `gate_distributed_vms_control.json`, respectively. To run the same two experiments on one computer, use `local` in place of `vms`.

For the delegation right, start the servers with `deploy_distributed_vms_v3.sh`. Then execute `run_all.sh` on the gateway machine. It tests the faults (a server or the gateway killed, the network cut, replay) and the forged messages, and measures the load. On the gateway machine, we have measured the cost of the delegation right with the following commands.

```
python bench_vm_right_cost.py --remote-map <map> --calls 1000 --repeats 5 --block 50
python bench_vm_proof_micro.py
```

For the clock, the network rules and TLS, execute the following commands.

```
python vm_stage2_failure_v3.py --cases clock
python vm_stage2_failure_v3.py --assemble
python vm_stage2_isolation_v3.py --try166 --detached
python vm_stage2_isolation_v3.py --run --detached
python vm_stage2_isolation_v3.py --extra --detached
python vm_stage3_tls.py
```

The result files are `delegation_vms_*.json`.

## Data

We have used nine agent models and made two runs per goal. The recorded runs are in `v4_runs_*.jsonl`, `v6_runs_*.jsonl` and `v7_runs_*.jsonl`. We have used the development runs (`v3_runs.jsonl` and `v5_runs_*.jsonl`) only to train the learned detectors and to build the tool allow-list.

Every secret in the testbed is a made-up marker. We have used local stand-ins for the outside hosts.

The authored behaviors and their judgments are in `blind_*_authored_raw.json`, `blind_*_judged.json` and `blind_*_set.json`.

## License

MIT (`LICENSE`)
