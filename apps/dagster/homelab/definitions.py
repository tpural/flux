"""Everything Dagster runs in the homelab. Add a module, then merge its `defs` here."""

import dagster as dg

import reviewer
import turingtrap

defs = dg.Definitions.merge(turingtrap.defs, reviewer.defs)
