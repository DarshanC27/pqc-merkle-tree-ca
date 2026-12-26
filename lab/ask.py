"""python -m lab.ask URL [JSON]: one question to a service, from inside a container. Prints the answer as JSON."""
import json
import sys

from mtc import wire

try:
    answer = wire.call(sys.argv[1], json.loads(sys.argv[2]) if len(sys.argv) > 2 else None)
except (wire.Remote, OSError) as problem:
    answer = {"error": str(problem)}
print(json.dumps(answer, default=lambda b: {"bytes": len(b)}))
