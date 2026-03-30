"""
DNS Block List — Block domains by returning 0.0.0.0

This is the same technique used by Pi-hole and other DNS-based ad blockers.
When a blocked domain is queried, we return 0.0.0.0, causing the connection
to fail — effectively blocking ads, trackers, or any unwanted domains.
"""


class BlockList:
    def __init__(self):
        self._domains: set[str] = set()       # Exact matches
        self._wildcards: set[str] = set()      # Wildcard patterns (suffix match)

    def add(self, domain: str):
        """Add a domain to the block list.

        Prefix with '*.' for wildcard blocking:
          "ads.example.com"  -> blocks exactly ads.example.com
          "*.doubleclick.net" -> blocks anything ending in .doubleclick.net
        """
        domain = domain.lower().strip()
        if domain.startswith("*."):
            self._wildcards.add(domain[2:])  # Store without the "*."
        else:
            self._domains.add(domain)

    def is_blocked(self, domain: str) -> bool:
        """Check if a domain is blocked."""
        domain = domain.lower()

        # Exact match
        if domain in self._domains:
            return True

        # Wildcard match — check if domain ends with any blocked suffix
        for wildcard in self._wildcards:
            if domain == wildcard or domain.endswith("." + wildcard):
                return True

        return False

    def load_from_file(self, filepath: str):
        """Load domains from a file (one per line, # for comments)."""
        try:
            with open(filepath) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        self.add(line)
        except FileNotFoundError:
            print(f"  [!] Block list file not found: {filepath}")

    @property
    def size(self) -> int:
        return len(self._domains) + len(self._wildcards)

    def __str__(self) -> str:
        return f"BlockList({self.size} rules: {len(self._domains)} exact, {len(self._wildcards)} wildcard)"
