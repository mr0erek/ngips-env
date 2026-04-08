import random
from models import FirewallAction, FirewallObservation
from server.ai_firewall_environment import AIFirewallEnvironment   # Adjust if your folder name is different

def run_baseline(num_episodes: int = 20):
    """
    Baseline heuristic agent for the AI Firewall Environment.
    Uses a simple rule: BLOCK if anomaly_score > 0.6 else ALLOW.
    """
    env = AIFirewallEnvironment()
    
    scores = {0: [], 1: [], 2: []}  # task_level -> list of final security_scores
    
    print("Running baseline evaluation on AI Firewall Environment...\n")
    
    for task_id in range(3):
        task_name = ["Easy", "Medium", "Hard"][task_id]
        print(f"Task {task_id} ({task_name}):")
        
        for episode in range(num_episodes):
            obs: FirewallObservation = env.reset(task_id=task_id)
            done = False
            episode_reward = 0.0
            
            while not done:
                # Simple heuristic baseline
                decision = "BLOCK" if obs.anomaly_score > 0.60 else "ALLOW"
                
                action = FirewallAction(
                    decision=decision, 
                    reason=f"heuristic: anomaly_score={obs.anomaly_score:.2f}"
                )
                
                step_result = env.step(action)
                episode_reward += step_result.reward
                
                done = step_result.done
                if not done:
                    obs = step_result.observation
            
            final_security_score = env.state.security_score
            scores[task_id].append(final_security_score)
            
            if (episode + 1) % 5 == 0 or episode == num_episodes - 1:
                print(f"  Episode {episode+1:2d}/{num_episodes} → Security Score: {final_security_score:.4f}")
    
    # Final summary (reproducible because we set seed)
    print("\n" + "="*70)
    print("BASELINE RESULTS - AI Firewall Environment")
    print("="*70)
    for task_id, name in enumerate(["Easy", "Medium", "Hard"]):
        mean_score = sum(scores[task_id]) / len(scores[task_id])
        print(f"Task {task_id} ({name:6s}) : Mean Security Score = {mean_score:.4f}")
    print("="*70)
    print("Note: This baseline is deterministic with random.seed(42)")

if __name__ == "__main__":
    random.seed(42)   # Ensures reproducible scores across runs
    run_baseline(num_episodes=20)