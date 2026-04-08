from openenv.core.env_server import create_fastapi_app
from .ai_firewall_environment import AIFirewallEnvironment
from models import FirewallAction, FirewallObservation

def main():
    """Entry point for uvicorn / OpenEnv server"""
    env = AIFirewallEnvironment()
    app = create_fastapi_app(
        env_class=AIFirewallEnvironment,
        action_class=FirewallAction,
        observation_class=FirewallObservation,
        env_instance=env
    )
    return app

# This makes uvicorn server.app:app work
app = main()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("server.app:app", host="0.0.0.0", port=8000, reload=True)