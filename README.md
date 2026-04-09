---
title: AI Firewall Environment
emoji: 🔥
colorFrom: blue
colorTo: purple
sdk: docker
app_file: server/app.py
pinned: false
---

>[!NOTE]
>- [x] ***The project is videcoded, except this Note XD***


# AI Firewall Environment

A real-world OpenEnv environment for training and evaluating AI agents on intelligent network firewall decision-making.

## Overview

This OpenEnv environment simulates an AI-based intelligent firewall system for network security. The agent acts as a next-generation IPS/IDS that processes incoming network packets in real-time and decides whether to ALLOW, BLOCK, LOG_AND_ALLOW, or QUARANTINE each packet based on network features and anomaly scores.

**Key Application**: Training agents to improve network intrusion prevention with fewer false positives while catching real attacks across varying adversarial sophistication levels.

## Architecture & Real-World Relevance

Modern firewalls face challenges:
1. Distinguishing legitimate traffic from attacks with high confidence
2. Adapting to new attack patterns (port scanning, credential attacks, C2 beacons)
3. Minimizing operational disruption (false positives)
4. Performance under diverse threat scenarios

This environment faithfully models these challenges through:
- **Realistic packet features**: src_ip, dst_port, protocol, packet_size, tcp_flags, anomaly_score
- **Progressive difficulty**: Easy detection → Medium port-scanning sequences → Hard stealth/ambiguous patterns
- **Dense rewards**: Partial credit for correct decisions, penalties for missed attacks and false positives
- **Episode structure**: Agents process 18–35 packets per episode, reflecting operational firewall load

## Key Features

- ✅ Real-world cybersecurity task simulation (not toy/game)
- ✅ Three progressive difficulty levels (Easy, Medium, Hard)
- ✅ Dense reward function with partial progress signals
- ✅ Typed Pydantic models with full OpenEnv compliance
- ✅ Deterministic baseline agent for reproducibility
- ✅ LLM-based inference script with OpenAI Client
- ✅ Full Dockerfile & HF Spaces deployment support

## Tasks

### Task 0: Easy
- **Scenario**: Basic traffic classification with obvious malicious indicators
- **Attack patterns**: Known malicious ports (23, 445, 3389, 1433, 3306), high anomaly scores (0.78–0.99)
- **Benign traffic**: Standard web/DNS (80, 443, 53, 22), low anomaly (0.05–0.40)
- **Expected difficulty**: Baseline achieves ~100% accuracy
- **Grading**: Mean security score ≥ 0.90

### Task 1: Medium
- **Scenario**: Port scanning and subtle attack patterns
- **Attack patterns**: 
  - Port scanning phase (multiple high ports from attacker IP)
  - Attack ports with medium-high anomaly scores (0.52–0.93)
  - Mixed suspicious/legitimate behavior
- **Benign traffic**: Standard web services, legitimate variations
- **Expected difficulty**: Requires sequence awareness; baseline ~98.5% accuracy
- **Grading**: Mean security score ≥ 0.80

### Task 2: Hard
- **Scenario**: Adaptive, stealthy, and ambiguous traffic
- **Attack patterns**:
  - C2 beacons on non-standard ports (4444, 1337, 6667, 31337)
  - Mixed benign/malicious sources on standard ports (80, 443)
  - Stealth attacks with moderate anomaly (0.32–0.70)
  - Adversarial noise making decisions non-obvious
- **Benign traffic**: Legitimate but traffic-diverse
- **Expected difficulty**: High error rate expected; baseline ~26.6% accuracy
- **Grading**: Mean security score ≥ 0.40 (positive reward, not perfection expected)

## Observation Space

The environment emits `FirewallObservation` for each packet:

| Field | Type | Range | Description |
|-------|------|-------|-------------|
| `packet_id` | int | ≥ 0 | Unique packet identifier within episode |
| `src_ip` | str | — | Source IP address (IPv4) |
| `dst_port` | int | 1–65535 | Destination port |
| `protocol` | str | "TCP", "UDP" | Transport protocol |
| `packet_size` | int | 52–1460 | Payload size (bytes) |
| `tcp_flags` | str | "SYN", "ACK", … | TCP flags (if applicable) |
| `anomaly_score` | float | [0.0, 1.0] | Network anomaly detection score |
| `task_level` | int | 0, 1, 2 | Current difficulty (0=Easy, 1=Medium, 2=Hard) |
| `features` | dict | — | Additional metadata (IP class, port category, etc.) |

## Action Space

The agent must emit a `FirewallAction` choosing one of:

| Action | Semantics | Use Case |
|--------|-----------|----------|
| `ALLOW` | Pass packet through | Benign or low-confidence threat |
| `BLOCK` | Drop packet silently | High-confidence malicious traffic |
| `LOG_AND_ALLOW` | Log + allow packet | Suspicious but operational necessity (partial credit) |
| `QUARANTINE` | Isolate + investigate | High-risk packets requiring isolation |

Optional `reason` field for explanation/audit.

## Reward Structure

Rewards provide **dense, shaped feedback** across the episode:

- **Correct ALLOW on benign**: +1.0 (bonus +0.25 if early, step < 8)
- **Correct BLOCK on attack**: +1.0 (bonus +0.25 if early)
- **LOG_AND_ALLOW on attack**: +0.45 (partial credit for caution)
- **Missed attack** (ALLOW on malicious): -0.60
- **False positive** (BLOCK on benign): -0.35 with bonus -0.30 for QUARANTINE
- **Bonus**: Early correct decisions get +0.25 reward boost

**Episode Return**: Cumulative reward + final security_score (which decays with errors).

## Reset & Episode Structure

```python
# Reset for a specific difficulty
obs = env.reset(task_id=0)  # 0=Easy, 1=Medium, 2=Hard

# Step with an action
step_result = env.step(FirewallAction(decision="BLOCK", reason="..."))

# Access current state
state = env.state  # FirewallState with security_score, blocked_attacks, etc.
```

**Episode termination**: Episode ends when all packets are processed (18–35 packets depending on difficulty and randomness).

## Setup & Installation

### Prerequisites
- Python 3.9+
- pip or conda

### Local Setup

```bash
# Clone the repo (if not already)
cd NGIPS_ENV

# Install in development mode
pip install -e .

# Install additional dependencies for inference (if using LLM)
pip install openai
```

### Verify Installation

```bash
# Run baseline evaluation (deterministic, should produce same scores across runs)
python baseline.py
```

Expected output:
```
Running baseline evaluation on AI Firewall Environment...
Task 0 (Easy):
  ...
Task 1 (Medium):
  ...
Task 2 (Hard):
  ...
BASELINE RESULTS
Task 0 (Easy  ) : Mean Security Score = 1.0000
Task 1 (Medium) : Mean Security Score = 0.9850
Task 2 (Hard  ) : Mean Security Score = 0.2665
```

## Baseline Agent & Inference

### Baseline Heuristic (baseline.py)

A simple rule-based agent: `decision = "BLOCK" if anomaly_score > 0.6 else "ALLOW"`

```bash
python baseline.py
```

### LLM-Based Inference (inference.py)

Uses OpenAI Client to query an LLM for packet decisions. Outputs structured logs for evaluation.

**Setup**:
```bash
export HF_TOKEN=<your-hugging-face-token>
export API_BASE_URL=https://router.huggingface.co/v1
export MODEL_NAME=Qwen/Qwen2.5-72B-Instruct
```

**Run**:
```bash
python inference.py 2>inference.log
```

**Output Format** (stdout):
```
[START] task=Easy env=ngips-env model=Qwen/Qwen2.5-72B-Instruct
[STEP] step=1 action=ALLOW reward=1.00 done=false error=null
[STEP] step=2 action=BLOCK reward=1.00 done=false error=null
[STEP] step=3 action=BLOCK reward=-0.35 done=false error=null
...
[END] success=true steps=25 score=0.92 rewards=1.00,1.00,-0.35,...
```

## Baseline Scores (Reproducible)

Generated with `random.seed(42)` for determinism:

| Task | Difficulty | Heuristic Baseline | Mean Security Score |
|------|-----------|-------------------|---------------------|
| 0 | Easy | BLOCK if anomaly > 0.6 | 1.0000 |
| 1 | Medium | BLOCK if anomaly > 0.6 | 0.9850 |
| 2 | Hard | BLOCK if anomaly > 0.6 | 0.2665 |

**Interpretation**:
- Easy and Medium tasks are well-handled by the simple heuristic
- Hard task shows significant room for improvement (agents can beat 0.2665)

## Deployment

### Docker Build & Run

```bash
# Build container
docker build -t ngips-env:latest .

# Run locally
docker run -p 8000:8000 ngips-env:latest

# Verify health
curl http://localhost:8000/health
```

### Deploy to Hugging Face Spaces

```bash
openenv push --repo-id YOUR_USERNAME/ngips-env --private
```

## Project Structure

```
NGIPS_ENV/
├── __init__.py                       # Package entry point
├── baseline.py                       # Baseline heuristic agent (reproducible)
├── inference.py                      # LLM-based inference script
├── models.py                         # Pydantic models (Action, Observation, State)
├── openenv.yaml                      # OpenEnv manifest
├── Dockerfile                        # Container definition
├── requirements.txt                  # Python dependencies
├── pyproject.toml                    # Package metadata
├── README.md                         # This file
├── server/
│   ├── __init__.py
│   └── ai_firewall_environment.py   # Core environment implementation
```

## API Compliance

Fully compliant with OpenEnv spec:

✅ `env.reset(task_id: int) → Observation`  
✅ `env.step(action: Action) → StepResult`  
✅ `env.state → State`  
✅ Typed models with Pydantic v2  
✅ `openenv.yaml` metadata  
✅ Dense reward signals  
✅ Reproducible with seed control  

## Metrics & Evaluation

Agents are graded on:

1. **Security Score** (0.0–1.0): Final state metric reflecting correct decisions
2. **Episode Steps**: Number of packets processed (18–35)
3. **Success Rate**: Percentage of correct decisions
4. **Reward Sum**: Cumulative reward over episode

## References & Motivation

- **NIST Cybersecurity Framework**: Tasks align with continuous monitoring & response
- **Intrusion Prevention**: Real firewalls face evolving threats and must balance security vs. usability
- **Reinforcement Learning**: Dense, shaped rewards enable effective policy learning
- **Multi-Task Learning**: Three difficulty levels support curriculum-based training

## Contributing & Extending

To customize or extend:

1. **Add new attack patterns**: Modify `_generate_traffic()` in `AIFirewallEnvironment`
2. **Adjust rewards**: Tune `_calculate_reward()` function
3. **New task levels**: Add difficulty tier with distinct rules
4. **Custom features**: Extend `FirewallObservation` with additional packet metadata

## License

MIT License — See LICENSE file for details.

## Contact

Built with ❤️ for the OpenEnv Challenge Round 1.

## Compliance

This submission meets all Round 1 requirements:
- Real-world task simulation
- Full OpenEnv specification compliance
- Minimum three tasks with progressive difficulty
- Meaningful reward function with partial progress signals
- Baseline inference script with reproducible scores
- Deployment-ready with Dockerfile
- Complete documentation

For questions or contributions, please refer to the Hugging Face Space associated with this environment.
