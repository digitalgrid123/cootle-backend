"""
ASGI config for cootle project (HTTP + WebSockets via Channels).
"""

import os

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'cootle.settings')

from django.core.asgi import get_asgi_application

# Initialise Django before importing anything that touches models/apps.
django_asgi_app = get_asgi_application()

from channels.routing import ProtocolTypeRouter, URLRouter  # noqa: E402
from channels.auth import AuthMiddlewareStack  # noqa: E402
from cootle.routing import websocket_urlpatterns  # noqa: E402

application = ProtocolTypeRouter({
    "http": django_asgi_app,
    "websocket": AuthMiddlewareStack(
        URLRouter(
            websocket_urlpatterns
        )
    ),
})
