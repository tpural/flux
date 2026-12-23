"""Everything Dagster runs in the homelab. Add a module, then merge its `defs` here."""

import dagster as dg

import miners
import networks
import reviewer
import turingtrap

defs = dg.Definitions.merge(turingtrap.defs, networks.defs, reviewer.defs, miners.defs)
