"""Example 4: Customer-area API — list an organization's apps and fetch the first one.

``ZANAUTH_KEY`` is a static API key from your ZanAuth account, not an app secret.
"""

from __future__ import annotations

import os

from zanauth import Client

client = Client(
    "https://auth.zanauth.com",
    "manage",
    api_url=os.environ.get("ZANAUTH_API_URL", "https://zanauth.com"),
    api_token=lambda: os.environ["ZANAUTH_KEY"],
)
galaxy_id = os.environ["ZANAUTH_GALAXY_ID"]
solar_system_id = os.environ["ZANAUTH_SOLAR_SYSTEM_ID"]
planets = client.api.galaxies.solar_systems.planets

for planet in planets.list(galaxy_id, solar_system_id):
    print(planet["planet_id"], planet["display_name"])
    print(planets.get(galaxy_id, solar_system_id, planet["planet_id"]))
    break
