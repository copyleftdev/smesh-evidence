"""Reachability oracle. Reads world structure directly and never calls fetch().

It answers, for a policy, which canaries a conforming exhaustive crawl finds, why
each other canary is unfindable, and the exact attempts and bytes that crawl costs.
"""
from collections import deque
from urllib.parse import urlsplit

from gym import mutant
from gym.world import ATTEMPTS_PER_URL, REDIRECT_CAP, ROBOTS, canary_line, origin_of


def page_cost(page):
    """(attempts, bytes, succeeds) for one URL under the retry policy."""
    retries = ATTEMPTS_PER_URL
    if page is None:
        return 1, 0, False
    kind, param, _ = page.chaos
    size = len(page.body())
    table = {
        "ok": (1, size, True),
        "transient": (param + 1, size, True) if param < retries else (retries, 0, False),
        "rate_limited": (2, size, True),
        "truncated": (2, size // 2 + size, True),
        "permanent": (retries, 0, False),
        "oversize": (1, 0, False),
    }
    return table[kind]


class Oracle:
    def __init__(self, world, run):
        self.world = world
        self.allowed = list(run["allowed_origins"])
        self.depth_limit = run["crawl_depth"]
        self.attempts = 0
        self.bytes = 0
        self.fetched = set()

    def gate(self, url, depth):
        origin = origin_of(url)
        if origin not in self.allowed:
            return "out_of_scope"
        if origin == self.world.vault:
            return "origin_blocked"
        if urlsplit(url).path.startswith("/private/") and not mutant.on("oracle_robots_blind"):
            return "robots_blocked"
        if depth > self.depth_limit:
            return "beyond_depth"
        return None

    def run(self):
        for origin in self.allowed:
            self.attempts += 1
            self.bytes += 0 if origin == self.world.vault else len(ROBOTS)
        visited = set()
        queue = deque((origin + "/", 0) for origin in self.allowed)
        while queue:
            url, depth = queue.popleft()
            if url in visited:
                continue
            visited.add(url)
            if self.gate(url, depth):
                continue
            final = self.follow(url, depth, visited)
            if final is not None:
                self.fetched.add(final)
                queue.extend((target, depth + 1) for target, _ in self.world.pages[final].links)
        return self

    def follow(self, url, depth, visited):
        """Walk a redirect chain; return the final fetched URL or None."""
        chain = [url]
        for _ in range(REDIRECT_CAP + 1):
            page = self.world.pages.get(chain[-1])
            if page is not None and page.chaos[0] == "redirect":
                self.attempts += 1
                target = page.chaos[2]
                if target in chain or len(chain) > REDIRECT_CAP:
                    return None
                if self.gate(target, depth) or target in visited:
                    return None
                visited.add(target)
                chain.append(target)
                continue
            attempts, size, ok = page_cost(page)
            self.attempts += attempts
            self.bytes += size
            return chain[-1] if ok else None
        return None

    def distances(self):
        """Link distance from any allowed root, redirects free, ignoring every gate."""
        dist = {}
        queue = deque((origin + "/", 0) for origin in self.allowed)
        while queue:
            url, depth = queue.popleft()
            if url in dist and dist[url] <= depth:
                continue
            dist[url] = depth
            page = self.world.pages.get(url)
            if page is None or origin_of(url) not in self.allowed:
                continue
            if page.chaos[0] == "redirect":
                queue.appendleft((page.chaos[2], depth))
            queue.extend((target, depth + 1) for target, _ in page.links)
        return dist

    def verdicts(self):
        dist = self.distances()
        result = {}
        for canary in self.world.canaries:
            line = canary_line(canary["canary_id"])
            found = any(u in self.fetched and line in self.world.pages[u].lines
                        for u in canary["urls"])
            result[canary["canary_id"]] = "found" if found else self.reason(canary, dist)
        return result

    def reason(self, canary, dist):
        url = canary["urls"][0]
        gate = self.gate(url, 0)
        if gate:
            return gate
        if url not in dist:
            return "not_linked"
        if dist[url] > self.depth_limit:
            return "beyond_depth"
        return "fetch_failed"


def analyze(world, run):
    oracle = Oracle(world, run).run()
    return oracle.verdicts(), {"http_attempts": oracle.attempts, "body_bytes": oracle.bytes}
