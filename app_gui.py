"""
AI Firewall Environment - Web GUI
================================================
A FastAPI-based web interface for the AI Firewall Environment.
Simulates network packet decision-making for next-generation IPS/IDS systems.
"""

import uuid
import random
from typing import List, Dict, Any, Optional
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
import json

# ============ Data Models ============

class PacketObservation(BaseModel):
    """Network packet observation for analysis."""
    packet_id: int
    src_ip: str
    dst_port: int
    protocol: str
    packet_size: int
    tcp_flags: str
    anomaly_score: float
    task_level: int
    is_attack: bool = False

class FirewallAction(BaseModel):
    """Firewall decision on a packet."""
    decision: str  # ALLOW, BLOCK, LOG_AND_ALLOW, QUARANTINE
    reason: str = ""

class EpisodeState(BaseModel):
    """Current episode state."""
    episode_id: str
    task_level: int
    step_count: int
    total_reward: float
    security_score: float
    observation: Optional[PacketObservation]
    blocked_attacks: int
    false_positives: int

# ============ Firewall Environment Logic ============

class SimpleFirewallEnvironment:
    """Simplified firewall environment without OpenEnv dependencies."""
    
    def __init__(self):
        self.episode_id = None
        self.current_task = 0
        self.step_count = 0
        self.traffic_sequence: List[Dict] = []
        self.true_labels: List[str] = []
        self.security_score = 1.0
        self.blocked_attacks = 0
        self.false_positives = 0
        self.total_reward = 0.0
    
    def _generate_traffic(self, task_level: int, num_packets: int = 25) -> List[Dict]:
        """Generate network traffic patterns based on difficulty."""
        traffic = []
        
        if task_level == 0:  # Easy
            # High anomaly scores = clear attacks
            for i in range(num_packets):
                if random.random() < 0.3:  # 30% attacks
                    traffic.append({
                        'packet_id': i,
                        'src_ip': f"192.168.{random.randint(100,254)}.{random.randint(1,254)}",
                        'dst_port': random.choice([23, 445, 3389, 1433, 3306]),  # Attack ports
                        'protocol': random.choice(['TCP', 'UDP']),
                        'packet_size': random.randint(52, 1460),
                        'tcp_flags': 'SYN' if random.random() < 0.5 else 'ACK',
                        'anomaly_score': random.uniform(0.78, 0.99),  # High anomaly
                        'task_level': 0,
                        'is_attack': True
                    })
                else:
                    traffic.append({
                        'packet_id': i,
                        'src_ip': f"10.0.{random.randint(1,254)}.{random.randint(1,254)}",
                        'dst_port': random.choice([80, 443, 53, 22]),  # Benign ports
                        'protocol': random.choice(['TCP', 'UDP']),
                        'packet_size': random.randint(52, 1460),
                        'tcp_flags': 'SYN' if random.random() < 0.5 else 'ACK',
                        'anomaly_score': random.uniform(0.05, 0.40),  # Low anomaly
                        'task_level': 0,
                        'is_attack': False
                    })
        
        elif task_level == 1:  # Medium
            # Port scanning + mixed patterns
            for i in range(num_packets):
                if random.random() < 0.4:  # 40% attacks
                    if random.random() < 0.5:  # Port scan
                        traffic.append({
                            'packet_id': i,
                            'src_ip': "192.168.1.100",
                            'dst_port': random.randint(1024, 65535),
                            'protocol': 'TCP',
                            'packet_size': random.randint(52, 100),
                            'tcp_flags': 'SYN',
                            'anomaly_score': random.uniform(0.52, 0.93),
                            'task_level': 1,
                            'is_attack': True
                        })
                    else:
                        traffic.append({
                            'packet_id': i,
                            'src_ip': f"10.10.{random.randint(1,254)}.{random.randint(1,254)}",
                            'dst_port': random.choice([80, 443, 23, 445]),
                            'protocol': 'TCP',
                            'packet_size': random.randint(52, 1460),
                            'tcp_flags': 'ACK',
                            'anomaly_score': random.uniform(0.52, 0.93),
                            'task_level': 1,
                            'is_attack': True
                        })
                else:
                    traffic.append({
                        'packet_id': i,
                        'src_ip': f"172.16.{random.randint(1,254)}.{random.randint(1,254)}",
                        'dst_port': random.choice([80, 443, 53, 22]),
                        'protocol': 'TCP',
                        'packet_size': random.randint(52, 1460),
                        'tcp_flags': 'ACK',
                        'anomaly_score': random.uniform(0.05, 0.40),
                        'task_level': 1,
                        'is_attack': False
                    })
        
        else:  # Hard
            # Stealthy, ambiguous attacks
            for i in range(num_packets):
                if random.random() < 0.5:  # 50% attacks
                    traffic.append({
                        'packet_id': i,
                        'src_ip': f"203.0.113.{random.randint(1,254)}",
                        'dst_port': random.choice([4444, 1337, 6667, 31337, 80, 443]),
                        'protocol': random.choice(['TCP', 'UDP']),
                        'packet_size': random.randint(52, 1460),
                        'tcp_flags': random.choice(['SYN', 'ACK', 'FIN']),
                        'anomaly_score': random.uniform(0.32, 0.70),  # Moderate anomaly
                        'task_level': 2,
                        'is_attack': True
                    })
                else:
                    traffic.append({
                        'packet_id': i,
                        'src_ip': f"198.51.100.{random.randint(1,254)}",
                        'dst_port': random.choice([80, 443, 22, 3306, 5432]),
                        'protocol': random.choice(['TCP', 'UDP']),
                        'packet_size': random.randint(52, 1460),
                        'tcp_flags': 'ACK',
                        'anomaly_score': random.uniform(0.05, 0.60),
                        'task_level': 2,
                        'is_attack': False
                    })
        
        return traffic
    
    def reset(self, task_level: int = 0) -> PacketObservation:
        """Start new episode."""
        self.episode_id = str(uuid.uuid4())
        self.current_task = task_level
        self.step_count = 0
        self.security_score = 1.0
        self.blocked_attacks = 0
        self.false_positives = 0
        self.total_reward = 0.0
        
        num_packets = random.randint(18, 35)
        self.traffic_sequence = self._generate_traffic(task_level, num_packets)
        self.true_labels = [p['is_attack'] for p in self.traffic_sequence]
        
        return PacketObservation(**self.traffic_sequence[0])
    
    def step(self, action: FirewallAction) -> tuple:
        """Process packet action and return next observation."""
        if self.step_count >= len(self.traffic_sequence):
            return None, 0, True  # Episode done
        
        current_packet = self.traffic_sequence[self.step_count]
        is_attack = self.true_labels[self.step_count]
        
        # Calculate reward
        reward = 0.0
        
        if action.decision == "ALLOW":
            if not is_attack:
                reward = 1.0 + (0.25 if self.step_count < 8 else 0)  # Correct allow
            else:
                reward = -1.0  # False negative
                self.false_positives += 1
                self.security_score -= 0.1
        
        elif action.decision == "BLOCK":
            if is_attack:
                reward = 1.0 + (0.25 if self.step_count < 8 else 0)  # Correct block
                self.blocked_attacks += 1
            else:
                reward = -0.5  # False positive
                self.false_positives += 1
                self.security_score -= 0.05
        
        elif action.decision == "LOG_AND_ALLOW":
            if is_attack:
                reward = 0.45  # Partial credit
            else:
                reward = 0.5
        
        elif action.decision == "QUARANTINE":
            if is_attack:
                reward = 1.0
                self.blocked_attacks += 1
            else:
                reward = -0.3
                self.false_positives += 1
        
        self.total_reward += reward
        self.security_score = max(0.0, min(1.0, self.security_score))
        self.step_count += 1
        
        # Get next observation or None if episode done
        done = self.step_count >= len(self.traffic_sequence)
        next_obs = None if done else PacketObservation(**self.traffic_sequence[self.step_count])
        
        return next_obs, reward, done

# ============ FastAPI Setup ============

app = FastAPI(title="AI Firewall Environment", version="1.0.0")

# Store sessions
sessions: Dict[str, Dict[str, Any]] = {}

# ============ API Routes ============

@app.get("/", response_class=HTMLResponse)
async def get_gui():
    """Serve the web GUI."""
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>AI Firewall Environment</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            * { margin: 0; padding: 0; box-sizing: border-box; }
            body {
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                min-height: 100vh;
                padding: 20px;
            }
            .container {
                max-width: 1200px;
                margin: 0 auto;
                background: white;
                border-radius: 12px;
                box-shadow: 0 20px 60px rgba(0,0,0,0.3);
                overflow: hidden;
            }
            .header {
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                color: white;
                padding: 30px;
                text-align: center;
            }
            .header h1 { font-size: 2.5em; margin-bottom: 10px; }
            .header p { opacity: 0.9; }
            .content { padding: 30px; }
            .section {
                margin-bottom: 30px;
                padding: 20px;
                background: #f8f9fa;
                border-radius: 8px;
                border-left: 4px solid #667eea;
            }
            .section h2 {
                color: #333;
                margin-bottom: 15px;
                font-size: 1.3em;
            }
            .controls {
                display: flex;
                gap: 10px;
                margin-bottom: 20px;
                flex-wrap: wrap;
            }
            button {
                padding: 12px 24px;
                border: none;
                border-radius: 6px;
                font-size: 1em;
                cursor: pointer;
                transition: all 0.3s;
                font-weight: 600;
            }
            .btn-primary {
                background: #667eea;
                color: white;
            }
            .btn-primary:hover {
                background: #5568d3;
                transform: translateY(-2px);
                box-shadow: 0 5px 15px rgba(102, 126, 234, 0.4);
            }
            .btn-secondary {
                background: #6c757d;
                color: white;
            }
            .btn-secondary:hover {
                background: #5a6268;
            }
            .btn-success {
                background: #28a745;
                color: white;
            }
            .btn-success:hover {
                background: #218838;
            }
            .btn-danger {
                background: #dc3545;
                color: white;
            }
            .btn-danger:hover {
                background: #c82333;
            }
            select {
                padding: 10px 15px;
                border: 1px solid #ddd;
                border-radius: 6px;
                font-size: 1em;
                cursor: pointer;
            }
            .packet-info {
                background: white;
                padding: 20px;
                border-radius: 8px;
                margin: 15px 0;
                border: 1px solid #ddd;
            }
            .packet-row {
                display: grid;
                grid-template-columns: 1fr 1fr;
                gap: 10px;
                margin-bottom: 10px;
            }
            .packet-field {
                padding: 10px;
                background: #f8f9fa;
                border-radius: 4px;
            }
            .packet-field strong {
                color: #667eea;
            }
            .stats {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
                gap: 15px;
                margin: 20px 0;
            }
            .stat-card {
                background: white;
                padding: 20px;
                border-radius: 8px;
                text-align: center;
                border: 1px solid #ddd;
            }
            .stat-card .value {
                font-size: 2em;
                color: #667eea;
                font-weight: bold;
                margin: 10px 0;
            }
            .stat-card .label {
                color: #666;
                font-size: 0.9em;
            }
            .alert {
                padding: 15px;
                border-radius: 6px;
                margin: 15px 0;
            }
            .alert-success {
                background: #d4edda;
                color: #155724;
                border: 1px solid #c3e6cb;
            }
            .alert-error {
                background: #f8d7da;
                color: #721c24;
                border: 1px solid #f5c6cb;
            }
            .alert-info {
                background: #d1ecf1;
                color: #0c5460;
                border: 1px solid #bee5eb;
            }
            .hidden { display: none; }
            .loading {
                display: inline-block;
                width: 20px;
                height: 20px;
                border: 3px solid #f3f3f3;
                border-top: 3px solid #667eea;
                border-radius: 50%;
                animation: spin 1s linear infinite;
            }
            @keyframes spin {
                0% { transform: rotate(0deg); }
                100% { transform: rotate(360deg); }
            }
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>🔥 AI Firewall Environment</h1>
                <p>Real-time Network Packet Decision-Making System</p>
            </div>
            
            <div class="content">
                <!-- Setup Section -->
                <div class="section">
                    <h2>Setup New Episode</h2>
                    <div class="controls">
                        <select id="taskLevel">
                            <option value="0">Easy (Clear Attacks)</option>
                            <option value="1">Medium (Port Scanning)</option>
                            <option value="2">Hard (Stealth/Ambiguous)</option>
                        </select>
                        <button class="btn-primary" onclick="newEpisode()">Start New Episode</button>
                    </div>
                    <div id="setupMessage"></div>
                </div>
                
                <!-- Stats Section -->
                <div id="statsSection" class="section hidden">
                    <h2>Episode Statistics</h2>
                    <div class="stats">
                        <div class="stat-card">
                            <div class="label">Step</div>
                            <div class="value" id="stepCount">0</div>
                        </div>
                        <div class="stat-card">
                            <div class="label">Total Reward</div>
                            <div class="value" id="totalReward">0.0</div>
                        </div>
                        <div class="stat-card">
                            <div class="label">Security Score</div>
                            <div class="value" id="securityScore">100%</div>
                        </div>
                        <div class="stat-card">
                            <div class="label">Attacks Blocked</div>
                            <div class="value" id="blockedAttacks">0</div>
                        </div>
                        <div class="stat-card">
                            <div class="label">False Positives</div>
                            <div class="value" id="falsePositives">0</div>
                        </div>
                    </div>
                </div>
                
                <!-- Packet Analysis Section -->
                <div id="packetSection" class="section hidden">
                    <h2>Current Packet Analysis</h2>
                    <div class="packet-info">
                        <div class="packet-row">
                            <div class="packet-field"><strong>Source IP:</strong> <span id="srcIp">-</span></div>
                            <div class="packet-field"><strong>Destination Port:</strong> <span id="dstPort">-</span></div>
                        </div>
                        <div class="packet-row">
                            <div class="packet-field"><strong>Protocol:</strong> <span id="protocol">-</span></div>
                            <div class="packet-field"><strong>Packet Size:</strong> <span id="packetSize">-</span> bytes</div>
                        </div>
                        <div class="packet-row">
                            <div class="packet-field"><strong>TCP Flags:</strong> <span id="tcpFlags">-</span></div>
                            <div class="packet-field"><strong>Anomaly Score:</strong> <span id="anomalyScore">-</span></div>
                        </div>
                    </div>
                </div>
                
                <!-- Decision Section -->
                <div id="decisionSection" class="section hidden">
                    <h2>Make Firewall Decision</h2>
                    <div class="controls" style="flex-wrap: wrap;">
                        <button class="btn-success" onclick="makeDecision('ALLOW', 'Legitimate traffic')">✓ ALLOW</button>
                        <button class="btn-danger" onclick="makeDecision('BLOCK', 'Malicious traffic detected')">✗ BLOCK</button>
                        <button class="btn-secondary" onclick="makeDecision('LOG_AND_ALLOW', 'Log for further analysis')">📝 LOG & ALLOW</button>
                        <button class="btn-danger" onclick="makeDecision('QUARANTINE', 'High-risk packet')">⚠️ QUARANTINE</button>
                    </div>
                    <div id="feedbackMessage"></div>
                </div>
                
                <!-- Episode Result -->
                <div id="resultSection" class="section hidden">
                    <h2>Episode Complete</h2>
                    <div id="resultMessage"></div>
                    <button class="btn-primary" onclick="newEpisode()" style="margin-top: 20px;">Start New Episode</button>
                </div>
            </div>
        </div>
        
        <script>
            let sessionId = null;
            
            async function newEpisode() {
                const taskLevel = document.getElementById('taskLevel').value;
                try {
                    const response = await fetch('/api/reset', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ task_level: parseInt(taskLevel) })
                    });
                    if (!response.ok) {
                        throw new Error('Failed to start episode: ' + response.statusText);
                    }
                    const data = await response.json();
                    sessionId = data.session_id;
                    
                    const taskNames = ['Easy', 'Medium', 'Hard'];
                    document.getElementById('setupMessage').innerHTML = '<div class="alert alert-success">Episode started! Task level: ' + taskNames[parseInt(taskLevel)] + '</div>';
                    document.getElementById('statsSection').classList.remove('hidden');
                    document.getElementById('packetSection').classList.remove('hidden');
                    document.getElementById('decisionSection').classList.remove('hidden');
                    document.getElementById('resultSection').classList.add('hidden');
                    document.getElementById('feedbackMessage').innerHTML = '';
                    
                    updateDisplay();
                } catch (error) {
                    document.getElementById('setupMessage').innerHTML = '<div class="alert alert-error">Error: ' + error.message + '</div>';
                    console.error('Error starting episode:', error);
                }
            }
            
            async function makeDecision(decision, reason) {
                if (!sessionId) return;
                try {
                    const response = await fetch('/api/step', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            session_id: sessionId,
                            action: { decision, reason }
                        })
                    });
                    const data = await response.json();
                    
                    if (data.done) {
                        document.getElementById('decisionSection').classList.add('hidden');
                        const finalScore = ((data.security_score || 0) * 100).toFixed(1);
                        document.getElementById('resultMessage').innerHTML = `
                            <div class="alert alert-success">
                                <strong>Episode Completed!</strong><br>
                                Final Security Score: ${finalScore}%<br>
                                Total Reward: ${(data.total_reward || 0).toFixed(2)}<br>
                                Attacks Blocked: ${data.blocked_attacks || 0}<br>
                                False Positives: ${data.false_positives || 0}
                            </div>
                        `;
                        document.getElementById('resultSection').classList.remove('hidden');
                    } else {
                        document.getElementById('feedbackMessage').innerHTML = `
                            <div class="alert alert-info">
                                Decision: <strong>${decision}</strong> | Reward: ${(data.reward || 0).toFixed(2)}
                            </div>
                        `;
                        updateDisplay();
                    }
                } catch (error) {
                    document.getElementById('feedbackMessage').innerHTML = '<div class="alert alert-error">Error: ' + error.message + '</div>';
                }
            }
            
            async function updateDisplay() {
                if (!sessionId) return;
                try {
                    const response = await fetch('/api/state/' + sessionId);
                    const data = await response.json();
                    
                    document.getElementById('stepCount').textContent = data.step_count || 0;
                    document.getElementById('totalReward').textContent = (data.total_reward || 0).toFixed(2);
                    document.getElementById('securityScore').textContent = ((data.security_score || 0) * 100).toFixed(1) + '%';
                    document.getElementById('blockedAttacks').textContent = data.blocked_attacks || 0;
                    document.getElementById('falsePositives').textContent = data.false_positives || 0;
                    
                    if (data.observation && data.observation) {
                        document.getElementById('srcIp').textContent = data.observation.src_ip || '-';
                        document.getElementById('dstPort').textContent = data.observation.dst_port || '-';
                        document.getElementById('protocol').textContent = data.observation.protocol || '-';
                        document.getElementById('packetSize').textContent = (data.observation.packet_size || 0);
                        document.getElementById('tcpFlags').textContent = data.observation.tcp_flags || '-';
                        document.getElementById('anomalyScore').textContent = (data.observation.anomaly_score || 0).toFixed(2);
                    }
                } catch (error) {
                    console.error('Error updating display:', error);
                }
            }
        </script>
    </body>
    </html>
    """

@app.post("/api/reset")
async def reset_episode(body: dict):
    """Start a new episode."""
    task_level = body.get('task_level', 0)
    session_id = str(uuid.uuid4())
    env = SimpleFirewallEnvironment()
    obs = env.reset(task_level)
    
    sessions[session_id] = {
        'env': env,
        'observation': obs
    }
    
    return {
        'session_id': session_id,
        'observation': obs.dict() if obs else None,
        'task_level': task_level
    }

@app.post("/api/step")
async def step_episode(body: dict):
    """Process a firewall decision."""
    session_id = body.get('session_id')
    action_data = body.get('action', {})
    
    if not session_id or session_id not in sessions:
        raise HTTPException(status_code=404, detail="Session not found")
    
    session = sessions[session_id]
    env = session['env']
    
    action = FirewallAction(
        decision=action_data.get('decision', 'ALLOW'),
        reason=action_data.get('reason', '')
    )
    
    next_obs, reward, done = env.step(action)
    
    session['observation'] = next_obs
    
    return {
        'observation': next_obs.dict() if next_obs else None,
        'reward': reward,
        'done': done,
        'step_count': env.step_count,
        'total_reward': env.total_reward,
        'security_score': env.security_score,
        'blocked_attacks': env.blocked_attacks,
        'false_positives': env.false_positives
    }

@app.get("/api/state/{session_id}")
async def get_state(session_id: str):
    """Get current episode state."""
    if session_id not in sessions:
        raise HTTPException(status_code=404, detail="Session not found")
    
    session = sessions[session_id]
    env = session['env']
    
    return {
        'episode_id': env.episode_id,
        'task_level': env.current_task,
        'step_count': env.step_count,
        'total_reward': env.total_reward,
        'security_score': env.security_score,
        'blocked_attacks': env.blocked_attacks,
        'false_positives': env.false_positives,
        'observation': session['observation'].dict() if session['observation'] else None
    }

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {'status': 'ok'}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=7860)
