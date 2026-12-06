"""Read the primary same-repository issue reference from a PR body."""
import re
import sys


def primary_issue(body):
    text = body.replace("\r\n", "\n")
    match = re.search(r"^(?:Closes|Refs) #([1-9][0-9]*)[ \t]*$", text, re.I | re.M)
    if match is None:
        raise ValueError("PR requires Closes #N or Refs #N on its own line")
    return match[1]


if __name__ == "__main__":
    try:
        print(primary_issue(sys.stdin.read()))
    except ValueError as error:
        sys.exit(str(error))
