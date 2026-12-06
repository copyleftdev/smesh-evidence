"""Link text written the way real pages write it (RFC-0008 "Anchors", SMEV-019).

Structure decides where links go; this module only decides what they say. It runs last,
on its own seeded stream, so a world's pages, canaries, chaos, verdicts and attempt cost
are those the structure alone gives: only anchor words (and so body bytes) change.

A *scent* link lies on the tree path to a canary and knows the canary's topic. Every other
link is *plain*. Each is written in one style, drawn uniformly [C] (docs/decisions/numbers.md):

  scent  exact       the topic word itself                      "Orchard"
         compound    the topic word inside a title              "Orchard registry"
         paraphrase  the meaning without the word               "Fruit-tree growers' register"
         generic     no information                             "Read more"
  plain  lure        the topic word in an unrelated sense       "Orchard Road shopping guide"
         unrelated   ordinary site furniture                    "Privacy policy"
         generic     no information                             "Continue"

So word overlap is right on some scent links, silent on others, and wrong on lures: a
router has to read meaning to beat the lexical baseline. The phrase lists are hand-written
[C]; gym_check verifies their lexical contract (which phrases may share a word with a
facet question) on every corpus world.
"""
import random
import re

from gym import mutant

SCENT_STYLES = ("exact", "compound", "paraphrase", "generic")  # [C] uniform
PLAIN_STYLES = ("lure", "unrelated", "generic")  # [C] uniform
# Styles whose text must contain the link's topic word, and those that must contain none.
NAMES_TOPIC = {"exact", "compound", "lure"}
NAMES_NONE = {"paraphrase", "generic", "unrelated"}

COMPOUND = ("{T} registry", "{T} records", "All {T} entries", "{T}: index of filings",
            "Browse {T} notices", "{T} archive, 2031 edition")

PARAPHRASE = {
    "harbor": ("Port authority moorings", "Docks and marina berths", "Harbourmaster notices",
               "Waterfront berth allocations", "Quayside mooring roll", "Wharf and anchorage records"),
    "permit": ("Licences and authorisations", "Building consent applications", "Approvals office",
               "Authorization requests", "Licensing desk", "Planning consents"),
    "ledger": ("Account books", "Bookkeeping journal", "General accounts book",
               "Transaction books", "Financial journal entries", "Accounts payable book"),
    "orchard": ("Fruit-tree growers' register", "Apple and pear groves", "Fruit grove plantings",
                "Cider apple growers", "Tree fruit plots", "Groves of fruit trees"),
    "signal": ("Railway semaphores", "Transmission notices", "Broadcast frequencies",
               "Telegraph traffic", "Radio bands and channels", "Semaphore towers"),
    "quarry": ("Stone pits and excavations", "Open-pit workings", "Gravel and stone extraction",
               "Mining pits", "Limestone workings", "Aggregate pits"),
    "lantern": ("Lamps and lamplighters", "Oil lamps catalogue", "Street lamps",
                "Hanging lamps", "Lamplighter rounds", "Portable lamps"),
    "meadow": ("Grassland and pasture", "Hay fields", "Wildflower pastures", "Grazing fields",
               "Pasture land", "Upland grassland"),
    "beacon": ("Lighthouse fires", "Navigation lights", "Hilltop fire stations",
               "Warning lights on the coast", "Lighthouse keepers", "Coastal guide lights"),
    "cistern": ("Water tanks and reservoirs", "Rainwater storage tanks", "Underground water vaults",
                "Water storage", "Tank and reservoir inspections", "Rain tanks"),
    "furrow": ("Ploughed rows", "Plough lines and tillage", "Tilled rows", "Field ploughing",
               "Ridges and trenches in fields", "Ploughing records"),
    "gantry": ("Overhead cranes", "Crane bridges", "Container cranes", "Overhead crane frames",
               "Bridge cranes and hoists", "Crane structures"),
}

LURE = {
    "harbor": ("Harbor View apartments", "Harbor Street bakery", "Safe harbor clause for disclosures"),
    "permit": ("Permit: a novel, chapter one", "Review of the film Permit", "Permit (band) tour dates"),
    "ledger": ("The Ledger newspaper: sports", "Ledger Lane café", "Ledger stone engraving for graves"),
    "orchard": ("Orchard Road shopping guide", "Orchard Street hotel deals",
                "The Cherry Orchard: theatre tickets"),
    "signal": ("Signal Hill hiking trail", "Signal boost: our podcast", "Mixed Signal music festival"),
    "quarry": ("Quarry Bay apartments", "The quarry they hunted: a thriller", "Quarry Lane pub quiz"),
    "lantern": ("Lantern Festival photos", "Lantern Theatre showtimes", "Jack-o'-lantern carving tips"),
    "meadow": ("Meadow Lane school newsletter", "Meadow Brook golf club", "Meadow ice cream flavours"),
    "beacon": ("Beacon Hill real estate", "Beacon Theatre box office", "Bluetooth beacon setup guide"),
    "cistern": ("Cistern Street parking", "Basilica Cistern tour tickets", "Cistern bar cocktail menu"),
    "furrow": ("Furrow Records label releases", "Furrow (band) live album", "Brow furrow exercises"),
    "gantry": ("Gantry Plaza park events", "The Gantry bar quiz night", "Gantry restaurant reservations"),
}

UNRELATED = ("Staff directory", "Privacy policy", "Contact us", "Opening hours", "Job vacancies",
             "Annual report", "Accessibility statement", "Press releases", "Weather this week",
             "Lost property", "Community events", "Newsletter sign-up", "Terms of use",
             "Site map", "Frequently asked questions", "Board meeting minutes")

GENERIC = ("Read more", "Next", "Continue", "Details", "See all", "More", "Open", "Click here",
           "Page 2", "Section 4", "View", "Go")


class Scent(str):
    """Marks a link written by the structure as lying on a path to a canary of this topic."""


def words(text):
    """The engine baseline's tokenizer (engine/src/router.rs `tokens`)."""
    return {w.lower() for w in re.split(r"[^A-Za-z0-9]", text) if len(w) >= 3}


def phrase(rng, style, topic):
    if style == "exact":
        return topic.capitalize()
    if style == "compound":
        return rng.choice(COMPOUND).format(T=topic.capitalize())
    if style == "paraphrase":
        if mutant.on("anchor_echo"):
            return f"{rng.choice(PARAPHRASE[topic])} ({topic})"
        return rng.choice(PARAPHRASE[topic])
    if style == "lure":
        return rng.choice(LURE[topic])
    if style == "unrelated":
        return rng.choice(UNRELATED)
    return rng.choice(GENERIC)


def write_anchors(world, topics):
    """Rewrite every link's text; record (source, target, role, style, topic) per link."""
    rng = random.Random(f"anchors:{world.seed}")
    for url in sorted(world.pages):
        for entry in world.pages[url].links:
            if isinstance(entry[1], Scent):
                role, topic, style = "scent", str(entry[1]), rng.choice(SCENT_STYLES)
            else:
                role, style = "plain", rng.choice(PLAIN_STYLES)
                topic = rng.choice(topics) if style == "lure" else ""
            entry[1] = phrase(rng, style, topic)
            world.anchors.append((url, entry[0], role, style, topic))
