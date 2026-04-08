from openenv.core.env_server import create_fastapi_app
from .ai_firewall_environment import AIFirewallEnvironment

# Import models with fallback
try:
    from ..models import FirewallAction, FirewallObservation
except (ImportError, ValueError):
    from models import FirewallAction, FirewallObservation

def main():
    """Entry point for uvicorn / OpenEnv server"""
    app = create_fastapi_app(
        env_class=AIFirewallEnvironment,
        action_class=FirewallAction,
        observation_class=FirewallObservation,
    )
    return app

# This makes uvicorn server.app:app work
app = main()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("server.app:app", host="0.0.0.0", port=8000, reload=True)