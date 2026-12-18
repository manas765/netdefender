# NETDEFENDER
Impact-aware, least-disruptive adaptive network defense (PRD v3.0).

## Setup
    python -m venv .venv && source .venv/bin/activate
    make install
    make test

## Layout
- core/ shared typed records (changes need all three approvals)
- config/ defaults.yaml and experiment configs
- traffic/, detection/ : Member A
- risk/, impact/, defence/, verify/, audit/, experiments/ : Member B
- api/, dashboard/ : Member C
