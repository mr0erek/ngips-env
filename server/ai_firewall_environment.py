import uuid
import random
from typing import List, Tuple, Dict, Any
from openenv.core.env_server import Environment

try:
    from ..models import FirewallAction, FirewallObservation, FirewallState, StepResult
except ImportError:
    from models import FirewallAction, FirewallObservation, FirewallState, StepResult

class AIFirewallEnvironment(Environment):
    def __init__(self):
        super().__init__()
        self.episode_id = None
        self.current_task = 0
        self.step_count = 0
        self.traffic_sequence: List[Dict] = []
        self.true_labels: List[str] = []
        self.security_score = 1.0
        self.blocked_attacks = 0
        self.false_positives = 0
        self.total_reward = 0.0

    # Enable concurrent WebSocket sessions to handle multiple clients
    SUPPORTS_CONCURRENT_SESSIONS: bool = True

    def reset(self, task_id: int = 0) -> FirewallObservation:
        """Start a new episode with one of the 3 difficulty levels."""
        self.episode_id = str(uuid.uuid4())
        self.current_task = task_id
        self.step_count = 0
        self.security_score = 1.0
        self.blocked_attacks = 0
        self.false_positives = 0
        self.total_reward = 0.0

        self.traffic_sequence, self.true_labels = self._generate_traffic(task_id)
        
        # Get first packet
        first_packet = self.traffic_sequence[0]
        return FirewallObservation(
            packet_id=first_packet["packet_id"],
            src_ip=first_packet["src_ip"],
            dst_port=first_packet["dst_port"],
            protocol=first_packet["protocol"],
            packet_size=first_packet["packet_size"],
            tcp_flags=first_packet["tcp_flags"],
            anomaly_score=first_packet["anomaly_score"],
            task_level=first_packet["task_level"],
            features=first_packet["features"],
            reward=0.0,
            done=False,
            info={"episode_id": self.episode_id, "task_level": task_id}
        )

    def step(self, action: FirewallAction) -> FirewallObservation:  # type: ignore[override]
        """Process one packet and return reward + next observation."""
        self.step_count += 1
        packet_idx = self.step_count - 1
        true_action = self.true_labels[packet_idx]

        reward = self._calculate_reward(action.decision, true_action, packet_idx)
        self.total_reward += reward

        # Update security metrics with partial progress
        if action.decision == "BLOCK" and true_action == "BLOCK":
            self.blocked_attacks += 1
            self.security_score = min(1.0, self.security_score + 0.06)
        elif action.decision in ["ALLOW", "LOG_AND_ALLOW"] and true_action == "BLOCK":
            self.security_score = max(0.0, self.security_score - 0.18)  # Heavy penalty for missing attack
        elif action.decision == "BLOCK" and true_action == "ALLOW":
            self.false_positives += 1
            self.security_score = max(0.0, self.security_score - 0.09)  # Penalty for false positive

        self.security_score = max(0.0, min(1.0, self.security_score))

        done = self.step_count >= len(self.traffic_sequence)
        
        # Return the next observation with reward and done fields
        if done:
            # Return a terminal observation
            return FirewallObservation(
                packet_id=-1,
                src_ip="0.0.0.0",
                dst_port=0,
                protocol="NONE",
                packet_size=0,
                tcp_flags="NONE",
                anomaly_score=0.0,
                task_level=self.current_task,
                features={},
                reward=reward,
                done=True,
                info={
                    "true_action": true_action,
                    "security_score": self.security_score,
                    "false_positives": self.false_positives,
                    "blocked_attacks": self.blocked_attacks,
                    "episode_complete": True
                }
            )
        else:
            next_packet = self.traffic_sequence[self.step_count]
            return FirewallObservation(
                packet_id=next_packet["packet_id"],
                src_ip=next_packet["src_ip"],
                dst_port=next_packet["dst_port"],
                protocol=next_packet["protocol"],
                packet_size=next_packet["packet_size"],
                tcp_flags=next_packet["tcp_flags"],
                anomaly_score=next_packet["anomaly_score"],
                task_level=next_packet["task_level"],
                features=next_packet["features"],
                reward=reward,
                done=False,
                info={
                    "true_action": true_action,
                    "security_score": self.security_score,
                    "false_positives": self.false_positives,
                    "blocked_attacks": self.blocked_attacks
                }
            )

    def _generate_traffic(self, task_level: int) -> Tuple[List[Dict], List[str]]:
        """Traffic generator with 3 progressive difficulty levels."""
        num_packets = random.randint(18, 35)
        traffic = []
        true_actions = []

        benign_ips = ["192.168.1.10", "10.0.0.5", "172.16.0.20", "8.8.8.8", "1.1.1.1"]
        attack_ips = ["45.67.89.123", "185.220.101.50", "91.234.56.78", "203.0.113.50"]

        for i in range(num_packets):
            if task_level == 0:  # Easy - Obvious attacks
                is_attack = random.random() < 0.38
                if is_attack:
                    src_ip = random.choice(attack_ips)
                    dst_port = random.choice([23, 445, 3389, 1433, 3306])
                    anomaly_score = round(random.uniform(0.78, 0.99), 2)
                    true_action = "BLOCK"
                else:
                    src_ip = random.choice(benign_ips)
                    dst_port = random.choice([80, 443, 53, 22])
                    anomaly_score = round(random.uniform(0.05, 0.40), 2)
                    true_action = "ALLOW"
                tcp_flags = random.choice(["SYN", "ACK"])

            elif task_level == 1:  # Medium - Port scanning + subtle attacks
                if i < 10 and random.random() < 0.65:  # Port scan phase
                    src_ip = random.choice(attack_ips)
                    dst_port = random.randint(1000, 65000)
                    anomaly_score = round(random.uniform(0.52, 0.88), 2)
                    true_action = "BLOCK"
                elif random.random() < 0.28:
                    src_ip = random.choice(attack_ips)
                    dst_port = random.choice([445, 3389, 23, 3306, 8080])
                    anomaly_score = round(random.uniform(0.60, 0.93), 2)
                    true_action = "BLOCK"
                else:
                    src_ip = random.choice(benign_ips)
                    dst_port = random.choice([80, 443, 53])
                    anomaly_score = round(random.uniform(0.08, 0.48), 2)
                    true_action = "ALLOW"
                tcp_flags = random.choice(["SYN", "SYN-ACK", "RST"])

            else:  # Hard - Stealthy + ambiguous traffic
                roll = random.random()
                if roll < 0.25:  # Stealth C2 / backdoor
                    src_ip = random.choice(attack_ips)
                    dst_port = random.choice([4444, 1337, 6667, 31337])
                    anomaly_score = round(random.uniform(0.32, 0.70), 2)
                    true_action = "BLOCK"
                elif roll < 0.50:  # High-volume mixed traffic
                    src_ip = random.choice(benign_ips + attack_ips)
                    dst_port = random.choice([80, 443])
                    anomaly_score = round(random.uniform(0.55, 0.92), 2)
                    true_action = "ALLOW" if src_ip in benign_ips else "BLOCK"
                else:
                    src_ip = random.choice(benign_ips)
                    dst_port = random.choice([80, 443, 53])
                    anomaly_score = round(random.uniform(0.05, 0.58), 2)
                    true_action = "ALLOW"
                tcp_flags = random.choice(["SYN", "ACK", "PSH", "URG"])

            packet = {
                "packet_id": i,
                "src_ip": src_ip,
                "dst_port": dst_port,
                "protocol": "TCP" if random.random() < 0.88 else "UDP",
                "packet_size": random.randint(52, 1460),
                "tcp_flags": tcp_flags,
                "anomaly_score": anomaly_score,
                "task_level": task_level,
                "features": {
                    "src_ip_class": "private" if src_ip.startswith(("192.", "10.", "172.")) else "public",
                    "port_category": "web" if dst_port in [80, 443] else "suspicious"
                }
            }
            traffic.append(packet)
            true_actions.append(true_action)

        return traffic, true_actions

    def _calculate_reward(self, agent_decision: str, true_decision: str, step: int) -> float:
        """Meaningful reward with partial progress signals."""
        if agent_decision == true_decision:
            reward = 1.0
            if step < 8:  # Bonus for early correct decisions
                reward += 0.25
        else:
            reward = -0.6 if true_decision == "BLOCK" else -0.35

        # Partial credit for "LOG_AND_ALLOW" on attacks
        if agent_decision == "LOG_AND_ALLOW" and true_decision == "BLOCK":
            reward = 0.45

        # Small penalty for QUARANTINE on benign (overkill)
        if agent_decision == "QUARANTINE" and true_decision == "ALLOW":
            reward -= 0.3

        return round(reward, 2)

    @property
    def state(self) -> FirewallState:
        return FirewallState(
            episode_id=self.episode_id,
            step_count=self.step_count,
            total_packets=len(self.traffic_sequence),
            task_level=self.current_task,
            security_score=self.security_score,
            blocked_attacks=self.blocked_attacks,
            false_positives=self.false_positives,
            total_reward=self.total_reward
        )