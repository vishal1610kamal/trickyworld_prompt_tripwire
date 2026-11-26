"""prompt-tripwire: find out who else reads the prompts you send to AI providers.

Plant unique bait (a link, a login and an API key) in the prompts you send to each provider, watch for anyone
using it, lock OpenRouter to zero-data-retention routes, keep Claude Code away from .env files, and compare
OpenRouter's public ZDR list over time.
"""

__version__ = "1.0.0"
