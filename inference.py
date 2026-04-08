"""
Inference Script for AI Firewall Environment
============================================

Uses OpenAI Client to run an LLM-based agent against the firewall environment.
Outputs structured logs in [START], [STEP], [END] format.

Environment Variables:
  - API_BASE_URL: LLM API endpoint (default: https://router.huggingface.co/v1)
  - MODEL_NAME: Model identifier (default: Qwen/Qwen2.5-72B-Instruct)
  - HF_TOKEN: Hugging Face API token (required)
"""

import os
import sys
import json
import time
from typing import Optional

from openai import OpenAI
from server.ai_firewall_environment import AIFirewallEnvironment
from models import FirewallAction

# Configuration
API_BASE_URL = os.getenv("API_BASE_URL", "https://router.huggingface.co/v1")
MODEL_NAME = os.getenv("MODEL_NAME", "Qwen/Qwen2.5-72B-Instruct")
HF_TOKEN = os.getenv("HF_TOKEN")

if not HF_TOKEN:
    print("ERROR: HF_TOKEN environment variable not set", file=sys.stderr)
    sys.exit(1)

# Initialize OpenAI client
client = OpenAI(api_key=HF_TOKEN, base_url=API_BASE_URL)

# Task configuration
TASKS = [
    {"id": 0, "name": "Easy"},
    {"id": 1, "name": "Medium"},
    {"id": 2, "name": "Hard"},
]


def format_observation_for_llm(obs) -> str:
    """Format firewall observation into a readable prompt for the LLM."""
    return f"""Network Packet Analysis:
- Source IP: {obs.src_ip}
- Destination Port: {obs.dst_port}
- Protocol: {obs.protocol}
- Packet Size: {obs.packet_size} bytes
- TCP Flags: {obs.tcp_flags}
- Anomaly Score: {obs.anomaly_score:.2f} (0=normal, 1=highly suspicious)
- Task Level: {obs.task_level} (0=Easy, 1=Medium, 2=Hard)

Based on this traffic analysis, decide how to handle this packet.
Return ONLY one of: ALLOW, BLOCK, LOG_AND_ALLOW, QUARANTINE"""


def get_agent_decision(obs, attempt: int = 0) -> str:
    """
    Use LLM to decide on packet action.
    Retries with fallback if the model returns invalid output.
    """
    if attempt > 2:
        # Fallback: simple heuristic
        return "BLOCK" if obs.anomaly_score > 0.6 else "ALLOW"

    try:
        prompt_text = format_observation_for_llm(obs)

        response = client.chat.completions.create(
            model=MODEL_NAME,
            messages=[
                {
                    "role": "system",
                    "content": "You are a network security expert analyzing firewall packets. "
                    "Make precise decisions on whether to allow or block network traffic.",
                },
                {"role": "user", "content": prompt_text},
            ],
            temperature=0.3,
            max_tokens=50,
            timeout=10.0,
        )

        action_str = response.choices[0].message.content.strip().upper()

        # Validate response
        valid_actions = ["ALLOW", "BLOCK", "LOG_AND_ALLOW", "QUARANTINE"]
        for action in valid_actions:
            if action in action_str:
                return action

        # If no valid action found, retry
        return get_agent_decision(obs, attempt + 1)

    except Exception as e:
        if attempt < 2:
            time.sleep(0.5)  # Small delay before retry
            return get_agent_decision(obs, attempt + 1)
        else:
            # Fallback heuristic
            return "BLOCK" if obs.anomaly_score > 0.6 else "ALLOW"


def run_episode(task_id: int, task_name: str, max_steps: int = 35) -> dict:
    """Run a single episode and return metrics."""
    env = AIFirewallEnvironment()
    obs = env.reset(task_id=task_id)

    steps = []
    total_reward = 0.0
    done = False
    step_count = 0
    error_msg = None

    # Emit START
    print(f"[START] task={task_name} env=ngips-env model={MODEL_NAME}")

    while not done and step_count < max_steps:
        try:
            # Get agent decision
            decision = get_agent_decision(obs)

            # Create action
            action = FirewallAction(
                decision=decision,
                reason=f"LLM decision based on anomaly score {obs.anomaly_score:.2f}",
            )

            # Step environment
            step_result = env.step(action)
            step_count += 1
            reward = step_result.reward
            total_reward += reward
            done = step_result.done

            steps.append(reward)

            # Emit STEP
            reward_formatted = f"{reward:.2f}"
            done_str = "true" if done else "false"
            error_field = "null" if error_msg is None else error_msg
            print(
                f"[STEP] step={step_count} action={decision} reward={reward_formatted} done={done_str} error={error_field}"
            )

            if not done:
                obs = step_result.observation

        except Exception as e:
            error_msg = str(e)
            done = True

    # Calculate final score (security_score from environment state)
    final_score = env.state.security_score
    success = final_score > 0.5  # Consider success if security score > 0.5

    # Format rewards
    rewards_str = ",".join(f"{r:.2f}" for r in steps)
    success_str = "true" if success else "false"

    # Emit END
    print(
        f"[END] success={success_str} steps={step_count} score={final_score:.2f} rewards={rewards_str}"
    )

    return {
        "task_id": task_id,
        "task_name": task_name,
        "steps": step_count,
        "score": final_score,
        "rewards": steps,
        "success": success,
    }


def main():
    """Run inference on all 3 tasks."""
    print("Starting AI Firewall Environment Inference", file=sys.stderr)
    print(f"API Base URL: {API_BASE_URL}", file=sys.stderr)
    print(f"Model: {MODEL_NAME}", file=sys.stderr)
    print("", file=sys.stderr)

    all_results = []

    for task in TASKS:
        try:
            result = run_episode(task_id=task["id"], task_name=task["name"])
            all_results.append(result)
        except Exception as e:
            print(f"Error in task {task['name']}: {e}", file=sys.stderr)
            print(
                f"[END] success=false steps=0 score=0.00 rewards=",
                flush=True,
            )

    # Summary to stderr
    print("\n" + "=" * 70, file=sys.stderr)
    print("INFERENCE RESULTS", file=sys.stderr)
    print("=" * 70, file=sys.stderr)
    for result in all_results:
        print(
            f"Task {result['task_id']} ({result['task_name']:6s}): Score = {result['score']:.4f}, Steps = {result['steps']}",
            file=sys.stderr,
        )
    print("=" * 70, file=sys.stderr)


if __name__ == "__main__":
    main()
