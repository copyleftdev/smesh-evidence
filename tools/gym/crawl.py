"""Reference crawl: a minimal conforming breadth-first crawler that sees only fetch().

It is independent of the oracle: it parses robots text and link lines itself,
pays for every attempt, and accepts a canary only on an exact whole-line match.
"""
import hashlib
import re
from collections import deque
from urllib.parse import urlsplit

from gym import mutant
from gym.world import ATTEMPTS_PER_URL, REDIRECT_CAP, SIZE_CAP, fetch, origin_of

LINK = re.compile(r"^\[([^\]]*)\]\((\S+)\)$")
RETRYABLE = (429, 500, 503)


class Exhausted(Exception):
    pass


class Crawl:
    def __init__(self, world, run, budget):
        self.world = world
        self.allowed = list(run["allowed_origins"])
        self.depth_limit = run["crawl_depth"]
        self.targets = [f["facet_id"] for f in run["facets"]]
        self.budget = budget
        self.attempts = 0
        self.bytes = 0
        self.waited = 0
        self.robots = {}
        self.skips = {}
        self.found = {}
        self.transcript = []

    def get(self, url, attempt):
        if self.attempts >= self.budget:
            raise Exhausted
        self.attempts += 1
        response = fetch(self.world, url, attempt)
        self.bytes += len(response.body)
        self.transcript.append((url, attempt, response.status, len(response.body)))
        return response

    def disallowed(self, origin):
        if origin not in self.robots:
            response = self.get(origin + "/robots.txt", 0)
            if response.status != 200:
                self.robots[origin] = None
            else:
                text = response.body.decode("utf-8", "replace").splitlines()
                self.robots[origin] = [line.split(":", 1)[1].strip() for line in text
                                       if line.lower().startswith("disallow:")]
        return self.robots[origin]

    def gate(self, url, depth):
        origin = origin_of(url)
        if origin not in self.allowed:
            return "out_of_scope"
        rules = self.disallowed(origin)
        if rules is None:
            return "origin_blocked"
        if any(rule and urlsplit(url).path.startswith(rule) for rule in rules):
            return "robots_blocked"
        if depth > self.depth_limit:
            return "beyond_depth"
        return None

    def retrieve(self, url):
        """Fetch one URL with bounded retries. Returns a response or None."""
        for attempt in range(ATTEMPTS_PER_URL):
            response = self.get(url, attempt)
            if response.declared > SIZE_CAP:
                return None
            if response.status in (301, 302):
                return response
            if response.status == 200 and response.declared in (-1, len(response.body)):
                return response
            if response.status not in RETRYABLE and response.status != 200:
                return None
            self.waited += response.retry_after
        return None

    def visit(self, url, depth, visited):
        chain = [url]
        for _ in range(REDIRECT_CAP + 1):
            response = self.retrieve(chain[-1])
            if response is None:
                self.skips.setdefault(chain[-1], "fetch_failed")
                return []
            if response.status == 200:
                return self.read(chain[-1], response.body)
            target = response.location
            if target in chain or len(chain) > REDIRECT_CAP:
                self.skips.setdefault(target, "fetch_failed")
                return []
            reason = self.gate(target, depth)
            if reason:
                self.skips.setdefault(target, reason)
                return []
            if target in visited:
                return []
            visited.add(target)
            chain.append(target)
        return []

    def read(self, url, body):
        lines = body.decode("utf-8").splitlines()
        family = hashlib.sha256(body).hexdigest()
        for cid in self.targets:
            exact = f"Canary {cid} is registered."
            hit = any(cid in line for line in lines) if mutant.on("decoy_accepted") \
                else exact in lines
            if hit:
                self.found.setdefault(cid, []).append((url, family))
        return [m[2] for m in map(LINK.match, lines) if m]

    def run(self):
        visited = set()
        queue = deque((origin + "/", 0) for origin in self.allowed)
        try:
            while queue:
                url, depth = queue.popleft()
                if url in visited:
                    continue
                visited.add(url)
                reason = self.gate(url, depth)
                if reason:
                    self.skips.setdefault(url, reason)
                    continue
                queue.extend((target, depth + 1) for target in self.visit(url, depth, visited))
        except Exhausted:
            return self, True
        return self, False

    def verdict(self, canary):
        if canary["canary_id"] in self.found:
            return "found"
        return self.skips.get(canary["urls"][0], "not_linked")

    def transcript_digest(self):
        return hashlib.sha256(repr(self.transcript).encode()).hexdigest()
