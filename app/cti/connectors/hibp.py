"""Daily Have I Been Pwned check for your verified domains."""
from ..breach import hibp


async def sync(conf, ctx):
    return await hibp(ctx["store"], set(ctx["domains"]))
