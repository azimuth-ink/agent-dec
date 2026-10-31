#!/usr/bin/env bash
# Regenerate and verify the runtime-adapter examples (S4): the FlowRunner
# run of quote-issue@2.1.0, its degraded variant, and — when langgraph is
# installed — the three-node LangGraph graph. Output directories under
# examples/runtime/ are regenerated with ephemeral keys and are not
# committed; the committed artifacts are the scripts. Exit non-zero on the
# first failure. Usage: tools/run_examples.sh  (from the repository root)
set -euo pipefail
cd "$(dirname "$0")/.."

python3 examples/runtime/run_quote_issue.py
python3 tools/verify_dec.py --dir examples/runtime/quote-issue --flow-registry examples/flow-bound/flows \
    --methods examples/methods --require-convergent

python3 examples/runtime/run_quote_issue.py --degraded
python3 tools/verify_dec.py --dir examples/runtime/quote-issue-degraded --flow-registry examples/flow-bound/flows \
    --methods examples/methods --require-convergent

if python3 -c "import langgraph" 2>/dev/null; then
  python3 examples/runtime/run_langgraph.py
  python3 tools/verify_dec.py --dir examples/runtime/langgraph --methods examples/methods
else
  echo "langgraph not installed: the LangGraph example is skipped (pip install agent-dec[langgraph])"
fi
echo "runtime examples: regenerated and verified"
