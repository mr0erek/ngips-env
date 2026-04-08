from dataclasses import dataclass, field
from typing import Literal, Dict, Any, Optional
from pydantic import BaseModel, Field
from openenv.core.env_server import Action, Observation, State


@dataclass
class StepResult:
    """Result from a step in the environment."""
    observation: Optional['Observation']
    reward: float
    done: bool
    info: Dict[str, Any] = field(default_factory=dict)


class FirewallAction(Action):
    """Action for the Firewall environment - decision on packet."""
    decision: Literal["ALLOW", "BLOCK", "LOG_AND_ALLOW", "QUARANTINE"]
    reason: str = ""


class FirewallObservation(Observation):
    """Observation from Firewall environment - network packet metadata."""
    packet_id: int
    src_ip: str
    dst_port: int
    protocol: str
    packet_size: int
    tcp_flags: str
    anomaly_score: float
    task_level: int
    features: Dict[str, Any] = Field(default_factory=dict)
    reward: float = 0.0
    done: bool = False
    info: Dict[str, Any] = Field(default_factory=dict)


class FirewallState(State):
    """State of the Firewall environment."""
    episode_id: str
    step_count: int = 0
    total_packets: int = 0
    task_level: int = 0
    security_score: float = 1.0
    blocked_attacks: int = 0
    false_positives: int = 0
    total_reward: float = 0.0


class NgipsEnvAction(Action):
    """Action for NGIPS environment - echoes messages."""
    message: str


class NgipsEnvObservation(Observation):
    """Observation for NGIPS environment - echoes messages back."""
    echoed_message: str
    message_length: int
    done: bool = False
    reward: float = 0.0
    metadata: Dict[str, Any] = Field(default_factory=dict)